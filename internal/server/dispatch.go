package server

import (
	"strconv"
	"strings"
)

func (s *Server) serveDispatch(c *wireConn) {
	defer c.close()
	dialect := 0
	xfrCount := 1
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
		case "CVR", "CVQ":
			xfrCount = xfrCountFromCVRArgs(msg.Args[1:])
			latest, minimum, downloadURL, infoURL := clientVersionInfoForCVR(dialect, msg.Args)
			c.send(msg.Command, trid, latest, latest, minimum, downloadURL, infoURL)
		case "USR":
			if len(msg.Args) < 4 {
				c.send("911", trid)
				return
			}
			authType := strings.ToUpper(msg.Args[1])
			validAuthType := (authType == "CTP" && dialect == 2) || (authType == "MD5" && dialect < 8) || (authType == "TWN" && dialect >= 8 && dialect < 15) || (authType == "SSO" && dialect >= 15)
			if !validAuthType || !strings.EqualFold(msg.Args[2], "I") {
				c.send("911", trid)
				return
			}
			email := NormalizeEmail(msg.Args[3])
			if !ValidEmail(email) {
				c.send("911", trid)
				return
			}
			address := s.publicServiceAddrWithOverride("notification", s.cfg.NotificationAddr, s.cfg.NotificationPublicAddr)
			if dialect >= 21 {
				c.send("XFR", trid, "NS", address, "U", "D", xfrCountCookie(xfrCount+1))
			} else if dialect >= 13 {
				c.send("XFR", trid, "NS", address, "U", "D")
			} else if dialect >= 7 {
				c.send("XFR", trid, "NS", address, "0", s.publicServiceAddrWithOverride("dispatch", s.cfg.DispatchAddr, s.cfg.DispatchPublicAddr))
			} else if dialect >= 3 {
				c.send("XFR", trid, "NS", address, "0")
			} else {
				c.send("XFR", trid, "NS", address)
			}
			return
		case "XFR":
			if len(msg.Args) < 2 || !strings.EqualFold(msg.Args[1], "NS") {
				return
			}
			address := s.publicServiceAddrWithOverride("notification", s.cfg.NotificationAddr, s.cfg.NotificationPublicAddr)
			if dialect >= 21 {
				c.send("XFR", trid, "NS", address, "U", "D", xfrCountCookie(xfrCount+1))
			} else if dialect >= 13 {
				c.send("XFR", trid, "NS", address, "U", "D")
			} else if dialect >= 7 {
				c.send("XFR", trid, "NS", address, "0", s.publicServiceAddrWithOverride("dispatch", s.cfg.DispatchAddr, s.cfg.DispatchPublicAddr))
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
