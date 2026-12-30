package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"io"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

// serviceName is also the source of the agent's messages in the Application channel.
// deploy/install-agent.ps1 registers both.
const serviceName = "siem-agent"

// asService runs the command as a Windows service. It returns false if it wasn't
// Windows' service manager that started this process.
func asService(command func(ctx context.Context, messages io.Writer) int) (code int, ok bool) {
	if started, err := svc.IsWindowsService(); err != nil || !started {
		return 0, false
	}
	log, err := eventlog.Open(serviceName)
	if err != nil {
		return 1, true
	}
	defer log.Close() //nolint:errcheck // the process ends
	if err := svc.Run(serviceName, &service{command: command, messages: channelWriter{log}}); err != nil {
		_ = log.Error(1, err.Error())
		return 1, true
	}
	return 0, true
}

type service struct {
	command  func(ctx context.Context, messages io.Writer) int
	messages io.Writer
}

// Execute implements svc.Handler. If the command ends by itself, its exit code tells
// Windows to start the service again.
func (s *service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (serviceSpecific bool, code uint32) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	ended := make(chan int, 1)
	go func() { ended <- s.command(ctx, s.messages) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case code := <-ended:
			return true, uint32(code) //nolint:gosec // it is 0, 1 or 2
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 20_000}
				stop()
				<-ended
				return false, 0
			}
		}
	}
}

// channelWriter writes each message of the agent as one event.
type channelWriter struct{ log *eventlog.Log }

func (w channelWriter) Write(line []byte) (int, error) {
	var message struct {
		Level string `json:"level"`
	}
	report := w.log.Error // also for what isn't JSON, such as a mistake in the config file
	if err := json.Unmarshal(line, &message); err == nil {
		switch message.Level {
		case "DEBUG", "INFO":
			report = w.log.Info
		case "WARN":
			report = w.log.Warning
		}
	}
	return len(line), report(1, string(bytes.TrimSpace(line)))
}
