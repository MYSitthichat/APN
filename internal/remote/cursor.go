package remote

// cursorReport is the FrameTypeCursor payload: the CSS cursor the viewer draws at its own mouse
// position. A cursor without a standard name (an application's own image on a Linux X11 host)
// also carries its image as base64 PNG with the hotspot; viewers before v1.3.47 ignore it and
// show Shape.
type cursorReport struct {
	Shape string `json:"shape"`
	PNG   string `json:"png,omitempty"`
	HX    int    `json:"hx,omitempty"`
	HY    int    `json:"hy,omitempty"`
}
