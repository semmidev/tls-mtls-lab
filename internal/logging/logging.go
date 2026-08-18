package logging

import (
	"log/slog"
	"os"
)

func New(verbose bool) *slog.Logger {
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}

	opts := &slog.HandlerOptions{Level: level, AddSource: false}
	return slog.New(slog.NewTextHandler(os.Stdout, opts))
}
