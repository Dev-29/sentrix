package alert

import (
	"slices"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var alertsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "alerts_total",
	Help: "New alerts, by the level of their rule.",
}, []string{"level"})

// Created counts a new alert.
func Created(level string) { alertsTotal.WithLabelValues(level).Inc() }

var levelPoints = map[string]int{"informational": 10, "low": 25, "medium": 45, "high": 65, "critical": 80}

const threatPoints = 15

// criticalities are the ratings of a host, from the lowest. An unrated host counts
// as the lowest.
var criticalities = []string{"", "low", "medium", "high", "critical"}

var criticalityPoints = map[string]int{"medium": 5, "high": 10, "critical": 20}

// RiskScore rates an alert from 0 to 100, to say which one to look at first: points
// for the level of the rule, plus points for the most critical host, plus points if
// a threat feed knows one of the addresses.
func RiskScore(level, criticality string, threatMatch bool) int {
	score := levelPoints[level] + criticalityPoints[criticality]
	if threatMatch {
		score += threatPoints
	}
	return min(score, 100)
}

// Higher returns the more critical of two ratings.
func Higher(a, b string) string {
	if slices.Index(criticalities, a) >= slices.Index(criticalities, b) {
		return a
	}
	return b
}
