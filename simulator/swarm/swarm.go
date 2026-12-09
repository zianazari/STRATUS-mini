// Package swarm models four quadcopters flying a diamond formation around a
// circle. Positions are analytic functions of time, so velocities are exact
// and every benign report is physically consistent; noise is added the way a
// GPS receiver adds it (slowly wandering, not jumping).
package swarm

import (
	"math"
	"math/rand/v2"
)

// Origin of the local north/east frame: an open area west of Turku.
const (
	OriginLat = 60.4380
	OriginLon = 22.1500
	Speed     = 8.0   // leader ground speed, m/s
	Radius    = 200.0 // leader circle radius, m
	AltMSL    = 120.0 // m
	AltRel    = 60.0  // m above home
)

// Drone is one formation member. Forward/Right is its slot relative to the
// leader, in the leader's body frame.
type Drone struct {
	SysID          int
	Name           string
	Forward, Right float64
	BootOffsetMS   uint32 // drones booted at different times

	noiseN, noiseE float64
}

// Formation returns the four drones (sysid 1 leads).
func Formation() []*Drone {
	return []*Drone{
		{SysID: 1, Name: "alpha", Forward: 0, Right: 0, BootOffsetMS: 312_000},
		{SysID: 2, Name: "bravo", Forward: -15, Right: -15, BootOffsetMS: 305_500},
		{SysID: 3, Name: "charlie", Forward: -15, Right: 15, BootOffsetMS: 298_250},
		{SysID: 4, Name: "delta", Forward: -30, Right: 0, BootOffsetMS: 301_750},
	}
}

// leader flies counter-clockwise around the origin.
func leader(t float64) (n, e, heading float64) {
	w := Speed / Radius
	a := w * t
	n, e = Radius*math.Sin(a), Radius*math.Cos(a)
	// velocity direction (north, east) = (cos a, -sin a); heading from north
	heading = math.Atan2(-math.Sin(a), math.Cos(a))
	return
}

// TruePosition is where the drone actually is (metres north/east of origin).
func (d *Drone) TruePosition(t float64) (n, e float64) {
	ln, le, h := leader(t)
	// body (forward, right) -> (north, east)
	n = ln + d.Forward*math.Cos(h) - d.Right*math.Sin(h)
	e = le + d.Forward*math.Sin(h) + d.Right*math.Cos(h)
	return
}

// Velocity is the time derivative of any position function, in m/s.
func Velocity(pos func(float64) (float64, float64), t float64) (vn, ve float64) {
	const h = 0.01
	n1, e1 := pos(t - h)
	n2, e2 := pos(t + h)
	return (n2 - n1) / (2 * h), (e2 - e1) / (2 * h)
}

// StepNoise advances the drone's GPS error by dt seconds (first-order
// Gauss-Markov: about 0.5 m standard deviation, 20 s correlation time) and
// returns it.
func (d *Drone) StepNoise(r *rand.Rand, dt float64) (n, e float64) {
	const sigma, tau = 0.5, 20.0
	k := math.Exp(-dt / tau)
	s := sigma * math.Sqrt(1-k*k)
	d.noiseN = d.noiseN*k + s*r.NormFloat64()
	d.noiseE = d.noiseE*k + s*r.NormFloat64()
	return d.noiseN, d.noiseE
}

// LatLon converts metres north/east of the origin to MAVLink degE7 integers.
func LatLon(n, e float64) (lat, lon int32) {
	const R = 6371000.0
	rad := math.Pi / 180
	la := OriginLat + n/R/rad
	lo := OriginLon + e/(R*math.Cos(OriginLat*rad))/rad
	return int32(math.Round(la * 1e7)), int32(math.Round(lo * 1e7))
}
