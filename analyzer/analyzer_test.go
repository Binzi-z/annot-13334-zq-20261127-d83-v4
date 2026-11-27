package analyzer_test

import (
	"testing"

	"example.invalid/local-fixture/analyzer"
	"example.invalid/local-fixture/fixture"
	"example.invalid/local-fixture/mask"
	"example.invalid/local-fixture/model"
	"example.invalid/local-fixture/testutil"
)

// 1) 关闭后复用槽号：旧代数引用判陈旧代，新代数正确关闭。
func TestSlotReuseAfterClose(t *testing.T) {
	sc := fixture.SlotReuse()
	if err := sc.Validate(); err != nil {
		t.Fatal(err)
	}
	rep := analyzer.Replay(sc, testutil.TopoOrder(t, sc))
	if !testutil.DefectAt(rep, "A4", analyzer.DefectStaleGeneration) {
		t.Fatalf("期望 A4 陈旧代，实际: %v", rep.Defects)
	}
	if testutil.DefectAt(rep, "A5", analyzer.DefectStaleGeneration) {
		t.Fatalf("A5 是正确第二代关闭，不应违规: %v", rep.Defects)
	}
}

// 2) 无继承权限的别名：不可继承别名被继承拒绝，可继承别名通过。
func TestNonInheritableAlias(t *testing.T) {
	sc := fixture.NonInheritableAlias()
	rep := analyzer.Replay(sc, testutil.TopoOrder(t, sc))
	if !testutil.DefectAt(rep, "B6", analyzer.DefectNotInheritable) {
		t.Fatalf("期望 B6 不可继承违规，实际: %v", rep.Defects)
	}
	if testutil.DefectAt(rep, "B7", analyzer.DefectNotInheritable) {
		t.Fatalf("B7 不应违规: %v", rep.Defects)
	}
}

// 3) 同号不同对象。
func TestSameSlotDifferentObject(t *testing.T) {
	sc := fixture.SameSlotDifferentObject()
	rep := analyzer.Replay(sc, testutil.TopoOrder(t, sc))
	if !testutil.DefectAt(rep, "C4", analyzer.DefectObjectMismatch) {
		t.Fatalf("期望 C4 对象不符，实际: %v", rep.Defects)
	}
}

// 4) 同位不同类型：异类权位被类别上限裁掉，整体安全。
func TestSamePositionDifferentType(t *testing.T) {
	sc := fixture.SamePositionDifferentType()
	rep := analyzer.Replay(sc, testutil.TopoOrder(t, sc))
	if len(rep.Defects) != 0 {
		t.Fatalf("正确裁剪下应安全，实际: %v", rep.Defects)
	}
}

// 同位不同类型（跨对象）：复制承接声明了类别不同的对象，既对象不符也类型不符。
func TestTypeMismatchOnDup(t *testing.T) {
	sc := &model.Scenario{
		Name:    "type-mismatch-on-dup",
		Objects: []model.Object{{ID: "F1", Class: mask.ClassFile}, {ID: "E1", Class: mask.ClassEvent}},
		Events: []model.Event{
			{ID: "1", Kind: model.KindCreate, Proc: "P", Slot: 1, Obj: "F1",
				Requested: mask.FileReadData},
			{ID: "2", Kind: model.KindDupSend, Proc: "P", SrcProc: "P", SrcSlot: 1,
				TID: "T", Requested: mask.GenericRead},
			// 源是 file 对象 F1，承接却声明 event 对象 E1。
			{ID: "3", Kind: model.KindDupAccept, Proc: "Q", TargetProc: "Q", Slot: 1,
				TID: "T", Obj: "E1"},
		},
	}
	rep := analyzer.Replay(sc, testutil.TopoOrder(t, sc))
	if !testutil.DefectAt(rep, "3", analyzer.DefectTypeMismatch) {
		t.Fatalf("期望类型不符缺陷，实际: %v", rep.Defects)
	}
	if !testutil.DefectAt(rep, "3", analyzer.DefectObjectMismatch) {
		t.Fatalf("同时应报对象不符，实际: %v", rep.Defects)
	}
}

// 5) 晚到的进程退出。
func TestLateProcessExit(t *testing.T) {
	sc := fixture.LateProcessExit()
	rep := analyzer.Replay(sc, testutil.TopoOrder(t, sc))
	if !testutil.DefectAt(rep, "E3x", analyzer.DefectProcessExited) {
		t.Fatalf("期望 E3x 进程已退出，实际: %v", rep.Defects)
	}
	if !testutil.DefectAt(rep, "E4x", analyzer.DefectDoubleExit) {
		t.Fatalf("期望 E4x 重复退出，实际: %v", rep.Defects)
	}
}

func TestPrivilegeEscalationIntersection(t *testing.T) {
	sc := fixture.PrivilegeEscalation()
	rep := analyzer.Replay(sc, testutil.TopoOrder(t, sc))
	if !rep.HasEscalation {
		t.Fatalf("期望提权，实际: %v", rep.Defects)
	}
	if !testutil.DefectAt(rep, "G3", analyzer.DefectPrivilegeEscalation) {
		t.Fatalf("期望 G3 提权，实际: %v", rep.Defects)
	}
}

func TestGenericAllCannotExceedSource(t *testing.T) {
	sc := fixture.GenericMaskNarrow()
	rep := analyzer.Replay(sc, testutil.TopoOrder(t, sc))
	if rep.HasEscalation {
		t.Fatalf("GENERIC_ALL 被源收窄后不应提权: %v", rep.Defects)
	}
}

func TestIndependentPathsNoSplicing(t *testing.T) {
	sc := fixture.IndependentPaths()
	rep := analyzer.Replay(sc, testutil.TopoOrder(t, sc))
	if rep.HasEscalation {
		t.Fatalf("独立路径各自收窄，不应提权: %v", rep.Defects)
	}
	if rep.Peak[model.ObjectID("F1")] < 2 {
		t.Fatalf("F1 活动峰值应 >=2，实际=%d", rep.Peak["F1"])
	}
}

// 直接构造“拼路径”尝试：只读源复制到目标槽，申请 GENERIC_ALL 也只能
// 拿到读，验证不会把源里不存在的权位拼给承接句柄。
func TestPathIndependenceAudit(t *testing.T) {
	sc := &model.Scenario{
		Name: "path-audit",
		Objects: []model.Object{
			{ID: "O", Class: mask.ClassFile},
		},
		Events: []model.Event{
			{ID: "1", Kind: model.KindCreate, Proc: "P", Slot: 1, Obj: "O",
				Requested: mask.FileReadData},
			{ID: "2", Kind: model.KindCreate, Proc: "P", Slot: 2, Obj: "O",
				Requested: mask.FileWriteData},
			// 只读源复制到 Q:h1，申请 GENERIC_ALL 也只能拿到读。
			{ID: "3", Kind: model.KindDupSend, Proc: "P", SrcProc: "P", SrcSlot: 1,
				TID: "X", Requested: mask.GenericAll},
			{ID: "4", Kind: model.KindDupAccept, Proc: "Q", TargetProc: "Q", Slot: 1,
				TID: "X", Obj: "O"},
		},
	}
	rep := analyzer.Replay(sc, testutil.TopoOrder(t, sc))
	if rep.HasEscalation {
		t.Fatalf("只读路径不应被拼出写: %v", rep.Defects)
	}
}
