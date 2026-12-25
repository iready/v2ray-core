package internet

import (
	"net"
	"sync/atomic"

	"github.com/v2fly/v2ray-core/v5/common"
	"github.com/v2fly/v2ray-core/v5/features/stats"
)

type Connection interface {
	net.Conn
}

type AbstractPacketConnReader interface {
	ReadFrom(p []byte) (n int, addr net.Addr, err error)
}

type AbstractPacketConnWriter interface {
	WriteTo(p []byte, addr net.Addr) (n int, err error)
}

type AbstractPacketConn interface {
	AbstractPacketConnReader
	AbstractPacketConnWriter
	common.Closable
}

type PacketConn interface {
	AbstractPacketConn
	net.PacketConn
}

type StatCouterConnection struct {
	Connection
	ReadCounter  stats.Counter
	WriteCounter stats.Counter
	OnRead       func(int)
	OnWrite      func(int)
	OnClose      func()
	closed       atomic.Bool
}

func (c *StatCouterConnection) AccountRead(nBytes int) {
	if nBytes <= 0 {
		return
	}
	if c.ReadCounter != nil {
		c.ReadCounter.Add(int64(nBytes))
	}
	if c.OnRead != nil {
		c.OnRead(nBytes)
	}
}

func (c *StatCouterConnection) AccountWrite(nBytes int) {
	if nBytes <= 0 {
		return
	}
	if c.WriteCounter != nil {
		c.WriteCounter.Add(int64(nBytes))
	}
	if c.OnWrite != nil {
		c.OnWrite(nBytes)
	}
}

func (c *StatCouterConnection) Read(b []byte) (int, error) {
	nBytes, err := c.Connection.Read(b)
	c.AccountRead(nBytes)
	return nBytes, err
}

func (c *StatCouterConnection) Write(b []byte) (int, error) {
	nBytes, err := c.Connection.Write(b)
	c.AccountWrite(nBytes)
	return nBytes, err
}

func (c *StatCouterConnection) Close() error {
	if c.closed.CompareAndSwap(false, true) && c.OnClose != nil {
		c.OnClose()
	}
	if c.Connection == nil {
		return nil
	}
	return c.Connection.Close()
}
