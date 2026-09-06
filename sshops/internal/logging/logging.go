// Package logging defines the Logger interface every sshops subpackage reports progress
// through, and the default StreamLogger implementation. sshops re-exports every symbol here
// under type aliases. The external sshops.Logger API remains unchanged.
package logging

import (
	"fmt"
	"io"
)

// Level enumerates the output severities the operations of sshops report through Logger.
type Level int

const (
	Info Level = iota
	Step
	Task
	Warn
	Error
	OK
)

// Logger receives progress and outcome messages from the operations of sshops. A caller
// determines how a message is presented, because sshops does not hold an opinion on color,
// destination stream, or structured capture.
type Logger interface {
	Print(level Level, msg string)
	PrintDivider(char string)
}

// StreamLogger routes Error-level messages to ErrOut and every other level to Out.
type StreamLogger struct {
	Out, ErrOut io.Writer
}

func (l StreamLogger) Print(level Level, msg string) {
	w := l.Out
	if level == Error {
		w = l.ErrOut
	}
	_, _ = fmt.Fprintln(w, msg)
}

func (l StreamLogger) PrintDivider(string) {}
