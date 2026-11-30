package cmd

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
	"github.com/spf13/cobra"

	"github.com/Superm4n97/artifacts/nats-agent/pkg/agent"
	"github.com/Superm4n97/artifacts/nats-agent/pkg/event"
)

// now is replaced in tests.
var now = time.Now

// sleep is replaced in tests.
var sleep = time.Sleep

// maxRetryWait caps the doubling wait between attempts.
const maxRetryWait = 30 * time.Second

type publishOpts struct {
	in          event.Input
	schemaName  string
	msgID       string
	maxAttempts int
	retryWait   time.Duration
}

func newPublishCmd() *cobra.Command {
	var o publishOpts
	c := &cobra.Command{
		Use:   "publish",
		Short: "Publish a backup event on <code>.backup.events",
		Long: `Connects with the agent Secret and sends this JSON as a request on
<code>.backup.events, then waits for the platform's answer:

  {
    "backupSessionName":       --backupSessionName,
    "backupSessionNamespace":  --backupSessionNamespace,
    "backupConfigurationName": --backupConfigurationName,
    "message":                 --message,
    "phase":                   --phase,
    "kind":                    AGENT_KIND from the Secret,
    "uuid":                    AGENT_UUID from the Secret,
    "time":                    now, RFC 3339 UTC
  }

Headers: schema-name (--schema-name), schema-version (v1) and Nats-Msg-Id (--msg-id,
or a new UUIDv7). <code> is the agent's code, taken from the server's
$SYS.REQ.USER.INFO answer.

Answers and what happens:
  no error headers                  saved, exit 0
  400, 422 or any other error code  the message is wrong, no retry, exit 1
  429                               sending too fast, retry
  503, timeout or no responders     platform can't save it now, retry

Every retry reuses the same Nats-Msg-Id, so the platform stores the event once. The
wait starts at --retry-wait and doubles each time, up to 30s. Pass the same --msg-id
when re-running the command for the same event.`,
		Example: `  nats-agent publish --secret-dir /etc/nats-agent \
    --backupSessionName bs-1 --backupSessionNamespace demo \
    --backupConfigurationName bc-1 --phase Succeeded --message 'backup done'`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := o.validate(); err != nil {
				return err
			}
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			ev, err := event.NewBackup(o.in, cfg.Kind, cfg.UUID, now())
			if err != nil {
				return err
			}
			body, err := json.Marshal(ev)
			if err != nil {
				return err
			}
			if o.msgID == "" {
				id, err := uuid.NewV7()
				if err != nil {
					return err
				}
				o.msgID = id.String()
			}

			c, err := agent.Connect(cfg)
			if err != nil {
				return err
			}
			defer c.Close()

			code, err := resolveCode(c, cfg)
			if err != nil {
				return err
			}
			subject := event.Subject(code)

			log.Printf("publishing to subject: %s", subject)

			h := nats.Header{}
			h.Set("schema-name", o.schemaName)
			h.Set("schema-version", event.SchemaVersion)
			h.Set("Nats-Msg-Id", o.msgID)
			if err := o.send(c, subject, body, h); err != nil {
				return err
			}
			log.Printf("published to %s (Nats-Msg-Id %s): %s", subject, o.msgID, body)
			fmt.Fprintln(cmd.OutOrStdout(), string(body))
			return nil
		},
	}
	f := c.Flags()
	f.StringVar(&o.in.BackupSessionName, "backupSessionName", "", "name of the BackupSession (required)")
	f.StringVar(&o.in.BackupSessionNamespace, "backupSessionNamespace", "", "namespace of the BackupSession (required)")
	f.StringVar(&o.in.BackupConfigurationName, "backupConfigurationName", "", "name of the BackupConfiguration (required)")
	f.StringVar(&o.in.Message, "message", "", "message (required)")
	f.StringVar(&o.in.Phase, "phase", "", "phase of the BackupSession (required)")
	for _, name := range []string{"backupSessionName", "backupSessionNamespace", "backupConfigurationName", "message", "phase"} {
		_ = c.MarkFlagRequired(name)
	}
	f.StringVar(&o.schemaName, "schema-name", event.SchemaSession,
		"kind of event: "+strings.Join(event.SchemaNames, ", "))
	f.StringVar(&o.msgID, "msg-id", "", "Nats-Msg-Id, a UUID; reuse it when re-sending the same event (default: a new UUIDv7)")
	f.IntVar(&o.maxAttempts, "max-attempts", 5, "attempts for a retryable answer (429, 503, timeout, no responders)")
	f.DurationVar(&o.retryWait, "retry-wait", 2*time.Second, "wait before the first retry; doubles each retry, up to 30s")
	return c
}

func (o *publishOpts) validate() error {
	if err := o.in.Validate(); err != nil {
		return err
	}
	if err := event.ValidateSchemaName(o.schemaName); err != nil {
		return err
	}
	if o.msgID != "" {
		if _, err := uuid.Parse(o.msgID); err != nil {
			return fmt.Errorf("msg-id %q is not a UUID: %w", o.msgID, err)
		}
	}
	if o.maxAttempts < 1 {
		return fmt.Errorf("max-attempts must be at least 1, got %d", o.maxAttempts)
	}
	if o.retryWait < 0 {
		return fmt.Errorf("retry-wait must not be negative, got %s", o.retryWait)
	}
	return nil
}

// send requests until the platform saves the event, refuses it for good, or the attempts
// run out. Every attempt carries the same headers, so the same Nats-Msg-Id.
func (o *publishOpts) send(c *agent.Client, subject string, body []byte, h nats.Header) error {
	wait := o.retryWait
	for attempt := 1; ; attempt++ {
		_, err := c.Request(subject, body, h)
		if err == nil {
			return nil
		}
		if !agent.Retryable(err) {
			return err
		}
		if attempt >= o.maxAttempts {
			return fmt.Errorf("gave up after %d attempts: %w", attempt, err)
		}
		log.Printf("attempt %d/%d: %v; retrying in %s", attempt, o.maxAttempts, err, wait)
		sleep(wait)
		wait = min(wait*2, maxRetryWait)
	}
}

// resolveCode takes the code from the server's grant, and falls back to computing it from
// AGENT_UUID when the server grants nothing (the computation is stable by contract).
func resolveCode(c *agent.Client, cfg agent.Config) (string, error) {
	computed := agent.Code(agent.AgentIdentity(cfg.UUID))
	info, err := c.UserInfo()
	if err != nil {
		return "", err
	}
	switch {
	case info.Code == "":
		log.Printf("server granted no code; using code %s computed from AGENT_UUID", computed)
		return computed, nil
	case info.Code != computed:
		log.Printf("warning: server code %s differs from computed %s; using the server's", info.Code, computed)
	}
	log.Printf("identity=%s code=%s", info.Identity, info.Code)
	return info.Code, nil
}

func loadConfig(cmd *cobra.Command) (agent.Config, error) {
	dir, _ := cmd.Flags().GetString("secret-dir")
	timeout, _ := cmd.Flags().GetDuration("timeout")
	return agent.LoadConfig(dir, timeout)
}
