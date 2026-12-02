// Package vdisplay gives a machine without a monitor a virtual one, so remote sessions capture a
// real, GPU-composed desktop instead of a stalled or software-rendered one.
//
// Windows: the signed Virtual Display Driver (IddCx, see driver/README.md) is installed when the
// user turns the feature on, and its device is enabled only while no physical monitor is active.
package vdisplay

import "errors"

// ErrUnsupported is returned where this OS has no virtual display support in APN.
var ErrUnsupported = errors.New("เครื่องนี้ยังไม่รองรับจอเสมือนของ APN")

// ErrForeignDriver is returned when the Virtual Display Driver was installed by someone else.
var ErrForeignDriver = errors.New("เครื่องนี้มี Virtual Display Driver ที่ติดตั้งไว้เองอยู่แล้ว APN จะไม่แตะต้อง ใช้ตัวนั้นแทน หรือถอนออกก่อนแล้วค่อยเปิดตัวเลือกนี้")

// ErrNeedAdmin is returned when installing the driver needs administrator rights.
var ErrNeedAdmin = errors.New("ติดตั้ง driver จอเสมือนต้องใช้สิทธิ์ผู้ดูแลระบบ: ติดตั้ง APN เป็น System Service หรือเปิด APN แบบ Run as administrator")

// Status is the virtual display state for the UI.
type Status struct {
	Supported bool `json:"supported"`
	Installed bool `json:"installed"` // driver package and device exist
	// Owned: APN installed it. A Virtual Display Driver the user installed themselves is never
	// switched, reconfigured or removed by APN.
	Owned    bool   `json:"owned"`
	Enabled  bool   `json:"enabled"`  // the virtual monitor is on
	Physical int    `json:"physical"` // active physical monitors
	Error    string `json:"error,omitempty"`
}
