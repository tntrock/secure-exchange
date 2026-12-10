package httpapi

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tntrock/secure-exchange/internal/forms"
)

func TestFormErrMapping(t *testing.T) {
	for _, c := range []struct {
		err    error
		status int
		body   string
	}{
		{&forms.ValidationError{Field: "title", Code: "required"}, 422, "validation"},
		{forms.ErrNotFound, 404, "not_found"},
		{forms.ErrGone, 410, "gone"},
		{forms.ErrFull, 410, "form_full"},
		{forms.ErrAlreadySent, 409, "already_submitted"},
		{forms.ErrLocked, 409, "fields_locked"},
		{forms.ErrPublicOff, 403, "public_forms_off"},
		{forms.ErrBadCode, 401, "invalid_code"},
		{fmt.Errorf("wrapped: %w", forms.ErrUnauthorized), 401, "unauthorized"},
		{errors.New("db down"), 500, "internal"},
	} {
		w := httptest.NewRecorder()
		formErr(w, c.err)
		if w.Code != c.status || !strings.Contains(w.Body.String(), `"`+c.body+`"`) {
			t.Errorf("%v: %d %s", c.err, w.Code, w.Body)
		}
	}
}
