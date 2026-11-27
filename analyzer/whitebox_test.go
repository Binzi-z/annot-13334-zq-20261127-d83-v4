package analyzer

import (
	"testing"

	"example.invalid/local-fixture/mask"
	"example.invalid/local-fixture/model"
)

// 白盒：存活句柄在路径矩阵里完全没有条目时，审计必须判提权（防身份键塌缩）。
func TestAuditMissingPathEntry(t *testing.T) {
	m := NewMachine(&model.Scenario{})
	p := m.ensureProc("P")
	p.handles[1] = &Handle{
		Slot: 1, Gen: 1, Object: "O", Class: mask.ClassFile,
		Granted: mask.FileReadData, Path: []model.EventID{"E"},
	}
	m.AuditPathIndependence()
	if !m.HasEscalation() {
		t.Fatal("缺少路径条目应判提权")
	}
}

// 白盒：句柄持有权位超出其独立路径交付权位时，审计判提权（防拼位）。
func TestAuditBitsExceedPathDelivery(t *testing.T) {
	m := NewMachine(&model.Scenario{})
	p := m.ensureProc("P")
	p.handles[1] = &Handle{
		Slot: 1, Gen: 1, Object: "O", Class: mask.ClassFile,
		Granted: mask.FileReadData | mask.FileWriteData, Path: []model.EventID{"E"},
	}
	// 该独立路径只交付了读。
	m.pathBits["O"] = map[string]mask.Mask{"P:h1#g1": mask.FileReadData}
	m.AuditPathIndependence()
	if !m.HasEscalation() {
		t.Fatal("持有写但路径只交付读，应判拼位提权")
	}
}

// 白盒：路径交付是持有权位超集时安全，无误报。
func TestAuditNoFalsePositive(t *testing.T) {
	m := NewMachine(&model.Scenario{})
	p := m.ensureProc("P")
	p.handles[1] = &Handle{
		Slot: 1, Gen: 1, Object: "O", Class: mask.ClassFile,
		Granted: mask.FileReadData, Path: []model.EventID{"E"},
	}
	m.pathBits["O"] = map[string]mask.Mask{
		"P:h1#g1": mask.FileReadData | mask.FileWriteData,
	}
	m.AuditPathIndependence()
	if m.HasEscalation() {
		t.Fatalf("持有权位是路径交付子集，不应提权: %v", m.Defects())
	}
}

// 白盒：克隆体指纹与原机一致，分歧后指纹改变且互不影响。
func TestCloneFingerprintIsolation(t *testing.T) {
	m := NewMachine(&model.Scenario{
		Objects: []model.Object{{ID: "O", Class: mask.ClassFile}},
	})
	m.Step(&model.Event{ID: "C1", Kind: model.KindCreate, Proc: "P", Slot: 1,
		Obj: "O", Requested: mask.FileReadData})
	c := m.Clone()
	if c.Fingerprint() != m.Fingerprint() {
		t.Fatal("克隆后初始指纹应一致")
	}
	// 在克隆体上推进一个新事件，原机不受影响。
	c.Step(&model.Event{ID: "X1", Kind: model.KindExit, Proc: "P"})
	if c.Fingerprint() == m.Fingerprint() {
		t.Fatal("分歧后克隆体指纹应与原机不同")
	}
	if len(m.procs["P"].handles) != 1 {
		t.Fatal("克隆体的推进不应影响原机句柄表")
	}
}
