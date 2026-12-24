package vless

// recordTracker follows the TLS records of the inner connection over the writes, to end the
// padding at the end of a record as Xray does (its commit 3f47266): what follows the last padded
// block is seen on the wire, and it is a row of TLS records only when it begins with one.
type recordTracker struct {
	lost            bool // not TLS, or not from its beginning
	header          [5]byte
	headerLen       int
	remaining       int // bytes of the current record still to come
	applicationData bool
	finished        bool // the first application data record, the client's Finished, is over
}

// next takes the next bytes and returns the position behind the last application data record
// that ends in them, 0 when there is none. The Finished does not count: the request behind it
// stays padded.
func (t *recordTracker) next(p []byte) (end int) {
	for i := 0; i < len(p) && !t.lost; {
		if t.remaining == 0 {
			n := copy(t.header[t.headerLen:], p[i:])
			t.headerLen += n
			i += n
			if t.headerLen < len(t.header) {
				break
			}
			t.headerLen = 0
			t.remaining = int(t.header[3])<<8 | int(t.header[4])
			t.applicationData = t.header[0] == 0x17
			if t.header[0] < 0x14 || t.header[0] > 0x17 || t.header[1] != 3 || t.remaining == 0 || t.remaining > 16384+2048 {
				t.lost = true
			}
			continue
		}
		n := min(t.remaining, len(p)-i)
		t.remaining -= n
		i += n
		if t.remaining == 0 && t.applicationData {
			if t.finished {
				end = i
			}
			t.finished = true
		}
	}
	if t.lost {
		return 0
	}
	return end
}
