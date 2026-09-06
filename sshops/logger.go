package sshops

import (
	"fmt"
	"io"
)

// Level enumerates the output severities the operations of this package report through Logger.
type Level int

const (
	Info Level = iota
	Step
	Task
	Warn
	Error
	OK
)

// Logger receives progress and outcome messages from the operations of this package, presented
// however a caller chooses because this package does not hold an opinion on color, destination
// stream, or structured capture.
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
