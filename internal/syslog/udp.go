package syslog

import (
	"bytes"
	"fmt"
)

// udpBuffer is how much the kernel should keep for this program. It keeps no more
// than net.core.rmem_max.
const udpBuffer = 8 << 20

func (s *Server) prepareUDP() {
	if err := s.udp.SetReadBuffer(udpBuffer); err != nil {
		s.log.Warn("can't enlarge the buffer for syslog over UDP", "error", err)
	}
	if err := countDrops(s.udp); err != nil {
		s.log.Warn("the kernel's drops of syslog over UDP can't be counted", "error", err)
	}
}

// readUDP takes one message from each datagram. It never waits for the queue: while
// it did, the kernel would drop datagrams from every sender.
func (s *Server) readUDP() error {
	datagram, control := make([]byte, 64<<10), make([]byte, 128) // a datagram can't be longer
	var before uint32
	for {
		n, m, _, sender, err := s.udp.ReadMsgUDPAddrPort(datagram, control)
		if closed(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("receive syslog over UDP: %w", err)
		}
		if total, ok := drops(control[:m]); ok {
			droppedTotal.WithLabelValues(inKernel).Add(float64(total - before)) // also right when it starts again at 0
			before = total
		}
		from, src, ok := s.source(sender.Addr())
		if !ok {
			droppedTotal.WithLabelValues(unknownSender).Inc()
			s.warn(unknownSender, "udp", from, nil)
			continue
		}
		if blank(datagram[:n]) {
			continue
		}
		if !s.udpPipe.tryAdd(src.event(from, "udp", bytes.Clone(datagram[:n]), false)) {
			droppedTotal.WithLabelValues(bufferFull).Inc()
			s.warn(bufferFull, "udp", from, nil)
		}
	}
}
