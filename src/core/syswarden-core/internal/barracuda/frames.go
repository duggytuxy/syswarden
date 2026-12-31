package barracuda

import (
	"bytes"
	"io"
	"net/netip"
	"strconv"

	v5 "syswarden-core/contracts/v5"
)

// A local relay may export the message portion of each Syslog record as
// decimal octet count, space and unmodified swb1 payload. The relay owns
// transport authentication, header removal and independent source binding.
// There is no delimiter following a frame, including the last one.
func ReadFrames(input io.Reader) (v5.BarracudaFrames, error) {
	const wireLimit = maxBatchBytes + 4*maxRows
	var empty v5.BarracudaFrames
	if input == nil {
		return empty, errInput
	}
	data, err := io.ReadAll(io.LimitReader(input, wireLimit+1))
	if err != nil || len(data) == 0 || len(data) > wireLimit {
		return empty, errInput
	}
	var rows bytes.Buffer
	report := v5.BarracudaFrames{Schema: v5.BarracudaFramesSchema}
	for len(data) > 0 {
		i := bytes.IndexByte(data[:min(len(data), 5)], ' ')
		if i <= 0 || report.Frames == maxRows {
			return empty, errInput
		}
		prefix := string(data[:i])
		n, err := strconv.Atoi(prefix)
		data = data[i+1:]
		if err != nil || n < 1 || n > maxRowBytes || n > len(data) || strconv.Itoa(n) != prefix ||
			rows.Len()+n+1 > maxBatchBytes || bytes.ContainsAny(data[:n], "\r\n") {
			return empty, errInput
		}
		rows.Write(data[:n])
		rows.WriteByte('\n')
		report.Frames++
		data = data[n:]
	}
	batch, err := Read(&rows)
	if err != nil {
		return empty, err
	}
	report.Duplicates = batch.duplicates
	clients := make(map[netip.Addr]bool)
	application := batch.rows[0].application
	for _, row := range batch.rows {
		if row.application != application {
			return empty, errInput
		}
		if row.client.Is4() {
			report.IPv4++
		} else {
			report.IPv6++
		}
		if row.action == "DENY" {
			report.Denials++
			if row.lockReported {
				report.LockedDenials++
				clients[row.client] = true
			}
		} else if row.lockReported {
			report.OtherLocks++
		}
	}
	report.Clients = len(clients)
	return report, nil
}
