// Package syslog receives syslog over UDP, TCP and TLS from devices that can't run
// the agent, and puts it into the queue.
//
// Syslog has no acknowledgements. What a sender has sent is lost if the server
// crashes before it is in the queue, and over UDP also if the server can't keep up.
// The package keeps that time short, makes TCP senders wait instead of dropping
// anything, and counts every event that it does drop.
package syslog
