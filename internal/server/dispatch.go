package server

import (
	"strconv"
	"strings"
)

func (s *Server) serveDispatch(c *wireConn) {
	defer c.close()
	dialect := 0
	for {
		msg, err := c.read()
		if err != nil {
			return
		}
		if len(msg.Args) == 0 {
			return
		}
		trid := msg.Args[0]
		switch msg.Command {
		case "VER":
			dialect = negotiateDialect(msg.Args[1:])
			if dialect == 0 {
				c.send("VER", trid, "0")
				return
			}
			c.send("VER", trid, msnpVersion(dialect))
		case "INF":
			if dialect == 0 || dialect >= 8 {
				return
			}
			c.send("INF", trid, "MD5")
		case "CVR":
			latest, minimum, downloadURL := clientVersionInfo(dialect)
			c.send("CVR", trid, latest, latest, minimum, downloadURL, "http://messenger.msn.com/")
		case "USR":
			if len(msg.Args) < 4 || !strings.EqualFold(msg.Args[2], "I") || (!strings.EqualFold(msg.Args[1], "MD5") && !strings.EqualFold(msg.Args[1], "TWN")) || (strings.EqualFold(msg.Args[1], "MD5") && dialect >= 8) || (strings.EqualFold(msg.Args[1], "TWN") && dialect < 8) {
				c.send("911", trid)
				return
			}
			email := NormalizeEmail(msg.Args[3])
			if !ValidEmail(email) {
				c.send("911", trid)
				return
			}
			address := publicAddress(s.cfg.PublicHost, s.cfg.NotificationAddr)
			if dialect >= 13 {
				c.send("XFR", trid, "NS", address, "U", "D")
			} else if dialect >= 7 {
				c.send("XFR", trid, "NS", address, "0", publicAddress(s.cfg.PublicHost, s.cfg.DispatchAddr))
			} else if dialect >= 3 {
				c.send("XFR", trid, "NS", address, "0")
			} else {
				c.send("XFR", trid, "NS", address)
			}
			return
		case "OUT":
			return
		default:
			return
		}
	}
}

func msnpVersion(dialect int) string {
	return "MSNP" + strconv.Itoa(dialect)
}
