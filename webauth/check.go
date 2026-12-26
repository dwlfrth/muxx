package webauth

import (
	"context"
	"errors"
	"fmt"

	"github.com/mjl-/sherpa"

	"github.com/dwlfrth/muxx/admin"
	"github.com/dwlfrth/muxx/mlog"
	"github.com/dwlfrth/muxx/mox-"
	"github.com/dwlfrth/muxx/store"
)

// Checkf logs a non-nil err and panics with it as sherpa error, for the API of a
// web interface: as user error for what the user caused, such as a refused
// settings change or password, or a canceled request, otherwise as server error.
func Checkf(ctx context.Context, log mlog.Log, err error, format string, args ...any) {
	if err == nil {
		return
	}
	code := "server:error"
	for _, uerr := range []error{mox.ErrConfig, admin.ErrRequest, store.ErrPasswordInvalid, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, uerr) {
			code = "user:error"
		}
	}
	xpanic(ctx, log, code, err, format, args...)
}

// Checkuserf is like Checkf, always with a user error.
func Checkuserf(ctx context.Context, log mlog.Log, err error, format string, args ...any) {
	if err != nil {
		xpanic(ctx, log, "user:error", err, format, args...)
	}
}

func xpanic(ctx context.Context, log mlog.Log, code string, err error, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	log.WithContext(ctx).Errorx(msg, err)
	panic(&sherpa.Error{Code: code, Message: fmt.Sprintf("%s: %s", msg, err)})
}
