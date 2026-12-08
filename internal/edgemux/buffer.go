package edgemux

// byteQueue is a credit-bounded FIFO queue of byte slices used by Stream.Read.
// It never blocks on Push; total buffered bytes are strictly bounded by the
// stream's per-stream receive credit window.
type byteQueue struct {
	chunks [][]byte
	head   int
	offset int
	size   int
}

func (q *byteQueue) push(b []byte) {
	if len(b) == 0 {
		return
	}
	q.chunks = append(q.chunks, b)
	q.size += len(b)
}

func (q *byteQueue) read(dst []byte) int {
	if q.size == 0 || len(dst) == 0 {
		return 0
	}
	n := 0
	for n < len(dst) && q.head < len(q.chunks) {
		cur := q.chunks[q.head][q.offset:]
		copied := copy(dst[n:], cur)
		n += copied
		q.offset += copied
		q.size -= copied
		if q.offset == len(q.chunks[q.head]) {
			q.chunks[q.head] = nil
			q.head++
			q.offset = 0
		}
	}
	if q.head == len(q.chunks) {
		q.chunks = q.chunks[:0]
		q.head = 0
		q.offset = 0
	} else if q.head >= 64 && q.head*2 >= len(q.chunks) {
		rem := copy(q.chunks, q.chunks[q.head:])
		clear(q.chunks[rem:])
		q.chunks = q.chunks[:rem]
		q.head = 0
	}
	return n
}

func (q *byteQueue) len() int {
	return q.size
}

func (q *byteQueue) reset() {
	clear(q.chunks)
	q.chunks = nil
	q.head = 0
	q.offset = 0
	q.size = 0
}

// frameQueue is a FIFO queue of Frames used for priority write queues and
// non-blocking control frame delivery.
type frameQueue struct {
	items []Frame
	head  int
}

func (q *frameQueue) push(f Frame) {
	q.items = append(q.items, f)
}

func (q *frameQueue) pop() (Frame, bool) {
	if q.head >= len(q.items) {
		return Frame{}, false
	}
	f := q.items[q.head]
	q.items[q.head] = Frame{}
	q.head++
	if q.head == len(q.items) {
		q.items = q.items[:0]
		q.head = 0
	} else if q.head >= 64 && q.head*2 >= len(q.items) {
		rem := copy(q.items, q.items[q.head:])
		clear(q.items[rem:])
		q.items = q.items[:rem]
		q.head = 0
	}
	return f, true
}

func (q *frameQueue) len() int {
	return len(q.items) - q.head
}

func (q *frameQueue) reset() {
	clear(q.items)
	q.items = nil
	q.head = 0
}
