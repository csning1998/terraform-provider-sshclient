// Package logging defines the Logger contract and StreamLogger re-exported by sshops via type aliases.
package logging

import (
	"fmt"
	"io"
)

type Level int

const (
	Info Level = iota
	Step
	Task
	Warn
	Error
	OK
)

type Logger interface {
	Print(level Level, msg string)
	PrintDivider(char string)
}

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
