package model_test

import (
	"testing"

	"example.invalid/local-fixture/fixture"
	"example.invalid/local-fixture/mask"
	"example.invalid/local-fixture/model"
)

func TestValidateRejectsUnknownAfter(t *testing.T) {
	sc := &model.Scenario{
		Objects: []model.Object{{ID: "O", Class: mask.ClassEvent}},
		Events: []model.Event{
			{ID: "E1", Kind: model.KindCreate, Proc: "P", Slot: 1, Obj: "O"},
			{ID: "E2", Kind: model.KindExit, Proc: "P", After: []model.EventID{"NOPE"}},
		},
	}
	if err := sc.Validate(); err == nil {
		t.Fatal("未知偏序边应报错")
	}
}

func TestValidateRejectsDanglingDup(t *testing.T) {
	sc := &model.Scenario{
		Objects: []model.Object{{ID: "O", Class: mask.ClassEvent}},
		Events: []model.Event{
			{ID: "E1", Kind: model.KindCreate, Proc: "P", Slot: 1, Obj: "O"},
			{ID: "E2", Kind: model.KindDupSend, Proc: "P", SrcProc: "P", SrcSlot: 1,
				TID: "T", Requested: mask.GenericRead},
		},
	}
	if err := sc.Validate(); err == nil {
		t.Fatal("有发送端无承接端应报错")
	}
}

func TestPrecedenceAcyclic(t *testing.T) {
	sc := fixture.PartialOrderAlwaysSafe()
	adj, explicit, err := sc.Precedence()
	if err != nil {
		t.Fatalf("合法偏序不应报错: %v", err)
	}
	if len(adj) == 0 {
		t.Fatal("应生成偏序邻接表")
	}
	if !explicit[[2]model.EventID{"K3", "K4"}] {
		t.Fatal("K3->K4 应是显式偏序边")
	}
}

func TestPrecedenceRejectsCycle(t *testing.T) {
	sc := &model.Scenario{
		Objects: []model.Object{{ID: "O", Class: mask.ClassEvent}},
		Events: []model.Event{
			{ID: "E1", Kind: model.KindExit, Proc: "P", After: []model.EventID{"E2"}},
			{ID: "E2", Kind: model.KindExit, Proc: "Q", After: []model.EventID{"E1"}},
		},
	}
	if _, _, err := sc.Precedence(); err == nil {
		t.Fatal("环状偏序应报错")
	}
}

// 不相干进程组：没有 spawn/dup 连接时应拆成独立组。
func TestGroupsDisconnected(t *testing.T) {
	sc := fixture.ScaleBuild(3, 2, 1)
	groups, procGroup := sc.Groups()
	if len(groups) != 3 {
		t.Fatalf("应有 3 个不相干组，实际=%d", len(groups))
	}
	if len(procGroup) != 6 {
		t.Fatalf("3 组 x 2 进程应共 6 个进程归属，实际=%d", len(procGroup))
	}
}

// 跨组复制后两个进程应同组。
func TestGroupsConnectedByDup(t *testing.T) {
	sc := &model.Scenario{
		Objects: []model.Object{{ID: "O", Class: mask.ClassFile}},
		Events: []model.Event{
			{ID: "1", Kind: model.KindCreate, Proc: "PA", Slot: 1, Obj: "O"},
			{ID: "2", Kind: model.KindDupSend, Proc: "PA", SrcProc: "PA", SrcSlot: 1,
				TID: "T", Requested: mask.GenericRead},
			{ID: "3", Kind: model.KindDupAccept, Proc: "PB", TargetProc: "PB", Slot: 1,
				TID: "T", Obj: "O"},
		},
	}
	groups, _ := sc.Groups()
	if len(groups) != 1 {
		t.Fatalf("dup 连接后应为 1 组，实际=%d", len(groups))
	}
}

func TestSlotKeyString(t *testing.T) {
	if got := (model.SlotKey{Slot: 7, Gen: 0}).String(); got != "h7" {
		t.Fatalf("通配代数格式错误: %s", got)
	}
	if got := (model.SlotKey{Slot: 7, Gen: 2}).String(); got != "h7#g2" {
		t.Fatalf("带代数格式错误: %s", got)
	}
}
