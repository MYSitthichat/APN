package remote

import (
	"math"

	"github.com/godbus/dbus/v5"
)

// GNOME display scaling and Mutter's screen cast (see wayland_mutter_linux.go).
//
// When the display layout is "logical" (fractional scaling turned on, or GNOME's
// scale-monitor-framebuffer feature), Mutter records a monitor at logical size x scale pixels and
// reads NotifyPointerMotionAbsolute coordinates in those stream pixels: it divides them by the
// scale (meta_stream_monitor_transform_position). The stream's "size" parameter, which APN uses
// for the picture and the mouse, is the logical size. Mouse positions in logical pixels then
// reached only 1/scale of the screen (at 200% the top-left quarter). In the "physical" layout,
// logical and stream pixels are the same and the scale is 1.

// Layout modes in org.gnome.Mutter.DisplayConfig.GetCurrentState ("layout-mode").
const (
	mutterLayoutLogical  = 1
	mutterLayoutPhysical = 2
)

// DisplayConfig.GetCurrentState reply parts (Mutter's LOGICAL_MONITOR_FORMAT, "(iiduba(ssss)a{sv})").
type dcMonitorSpec struct {
	Connector, Vendor, Product, Serial string
}

type dcLogicalMonitor struct {
	X, Y      int32
	Scale     float64
	Transform uint32
	Primary   bool
	Monitors  []dcMonitorSpec
	Props     map[string]dbus.Variant
}

// streamPixelScale is the number of stream pixels per logical pixel for the monitor Mutter
// records: the logical monitor holding connector (the stream's "output-name"), else the primary
// one. 1 when the layout is physical, unknown, or the scale makes no sense.
func streamPixelScale(logical []dcLogicalMonitor, layoutMode uint32, connector string) float64 {
	if layoutMode != mutterLayoutLogical {
		return 1
	}
	var pick *dcLogicalMonitor
	for i := range logical {
		for _, m := range logical[i].Monitors {
			if connector != "" && m.Connector == connector {
				pick = &logical[i]
			}
		}
	}
	if pick == nil {
		for i := range logical {
			if logical[i].Primary {
				pick = &logical[i]
				break
			}
		}
	}
	if pick == nil || math.IsNaN(pick.Scale) || pick.Scale < 0.5 || pick.Scale > 8 {
		return 1
	}
	return pick.Scale
}

// layoutModeOf reads the "layout-mode" property (0 when Mutter does not report it).
func layoutModeOf(props map[string]dbus.Variant) uint32 {
	v, ok := props["layout-mode"]
	if !ok {
		return 0
	}
	switch n := v.Value().(type) {
	case uint32:
		return n
	case int32:
		return uint32(n)
	}
	return 0
}

// streamPointer turns a pointer position in logical pixels of the recorded monitor into the
// stream pixels Mutter's NotifyPointerMotionAbsolute expects.
func streamPointer(x, y, scale float64) (float64, float64) {
	if scale <= 0 {
		scale = 1
	}
	return x * scale, y * scale
}
