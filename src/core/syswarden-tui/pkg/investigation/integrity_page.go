package investigation

import (
	"fmt"
	"strings"
	"time"
)

// MaxIntegrityPageBytes bounds the complete private page before decoding.
const MaxIntegrityPageBytes = 2048

// IntegrityPageText renders one independently authorized page for the
// standalone reader. Layer filtering is undefined for a file comparison.
func IntegrityPageText(raw []byte, expected [32]byte, scope, selection string, revision uint64, now time.Time, limited bool) (string, error) {
	if limited {
		return "", ErrFrame
	}
	var v IntegrityView
	if err := v.Replace(raw, expected, scope, selection, revision, now); err != nil {
		return "", err
	}
	return strings.Join(v.page.lines[:], "\n") + "\n", nil
}

// IntegrityView belongs to one event loop and scope. Start with the zero
// value and discard the view on logout. No key can modify the reviewed data.
type IntegrityView struct {
	scope    string
	revision uint64
	assessed int64
	last     time.Time
	page     integrityPage
}

type integrityPage struct {
	until  int64
	period string
	lines  [9]string
	focus  int
}

// Invalidate clears all displayed content on revocation or disconnection.
// Keep the scope and ordering checks for any subsequent delivery.
func (v *IntegrityView) Invalidate() { v.page = integrityPage{} }

func (v *IntegrityView) advance(now time.Time) bool {
	now = now.UTC()
	if now.Unix() <= 0 || now.Unix() > lastSecond || now.Before(v.last) {
		v.Invalidate()
		return false
	}
	v.last = now
	if now.Unix() >= v.page.until {
		v.Invalidate()
	}
	return true
}

// Replace requires a fresh grant binding the exact page digest, scope,
// selection and revision. A failed delivery also removes the old review.
func (v *IntegrityView) Replace(raw []byte, expected [32]byte, scope, selection string, revision uint64, now time.Time) error {
	if !v.advance(now) || v.scope != "" && v.scope != scope || revision <= v.revision {
		v.Invalidate()
		return ErrFrame
	}
	f, err := decodeIntegrityPage(raw, expected, scope, selection, revision, now)
	if err != nil || f.At < v.assessed {
		v.Invalidate()
		return ErrFrame
	}
	p := integrityPage{
		until: f.Until,
		period: "Read " + time.Unix(f.At, 0).UTC().Format(time.RFC3339) +
			" | Expires " + time.Unix(f.Until, 0).UTC().Format(time.RFC3339),
		lines: f.Review.lines(),
	}
	// Keep focus only for the same complete incident and selection digests.
	if p.lines[0] == v.page.lines[0] && p.lines[1] == v.page.lines[1] {
		p.focus = v.page.focus
	}
	v.scope, v.revision, v.assessed, v.page = f.Scope, f.Revision, f.At, p
	return nil
}

// Key navigates by logical line so resizing never changes the focus.
func (v *IntegrityView) Key(key string, now time.Time) {
	if !v.advance(now) || v.page.until == 0 {
		return
	}
	p := &v.page
	switch key {
	case "up", "k":
		p.focus = max(0, p.focus-1)
	case "down", "j":
		p.focus = min(len(p.lines)-1, p.focus+1)
	case "home":
		p.focus = 0
	case "end":
		p.focus = len(p.lines) - 1
	}
}

// Lines checks expiry even on resize. The nine ASCII lines fit at 80x24
// with both full digests and at most one continuation per logical line.
func (v *IntegrityView) Lines(width, height int, now time.Time) []string {
	v.advance(now)
	if width < 1 || height < 1 {
		return nil
	}
	if width < 80 || height < 24 {
		const prompt = "Resize to 80x24"
		return []string{prompt[:min(width, len(prompt))]}
	}
	p := &v.page
	if p.until == 0 {
		return []string{"SYSwarden | READ ONLY | Integrity review unavailable"}
	}
	out := make([]string, 0, 24)
	out = append(out, "SYSwarden | Integrity review | READ ONLY | Historical", p.period, "")
	for i, line := range p.lines {
		prefix := "  "
		if i == p.focus {
			prefix = "> "
		}
		if len(line) > width-len(prefix) {
			// Only the signal, claim and qualification lines can wrap.
			cut := strings.LastIndexByte(line[:width-len(prefix)+1], ' ')
			out = append(out, prefix+line[:cut])
			line, prefix = line[cut+1:], "    "
		}
		out = append(out, prefix+line)
	}
	return append(out, "", fmt.Sprintf("Line %d/%d | Up/Down or k/j Move | Home First | End Last", p.focus+1, len(p.lines)))
}
