package engine_test

import (
	"testing"

	"example.invalid/local-fixture/engine"
	"example.invalid/local-fixture/fixture"
	"example.invalid/local-fixture/mask"
	"example.invalid/local-fixture/model"
)

// 规模检查：跨多个不相干进程组，逐组摄入，每批只重算新到的那一个组，
// 且每组保留的活动对象峰值等于组内进程数（对象沿进程链复制、不关闭）。
func TestScaleIncrementalRecompute(t *testing.T) {
	const groups, procsPerGroup, handlesPerProc = 4, 3, 2
	sc := fixture.ScaleBuild(groups, procsPerGroup, handlesPerProc)
	batches := fixture.ScaleBatches(sc, groups)
	if len(batches) != groups {
		t.Fatalf("批次数=%d，期望 %d", len(batches), groups)
	}

	eng := engine.New(sc.Objects)
	for i, batch := range batches {
		rep, err := eng.IngestBatch(batch)
		if err != nil {
			t.Fatalf("第 %d 批摄入失败: %v", i, err)
		}
		if rep.TotalGroups != i+1 {
			t.Fatalf("第 %d 批后组数=%d，期望 %d", i, rep.TotalGroups, i+1)
		}
		if len(rep.RecomputedGroups) != 1 {
			t.Fatalf("第 %d 批应只重算 1 个新组，实际=%v", i, rep.RecomputedGroups)
		}
	}

	// 每个组只应被重算一次（首次摄入时），且峰值被保留。
	for _, gr := range eng.AllResults() {
		if gr.RecomputeCnt != 1 {
			t.Fatalf("组 %d 被重算 %d 次，期望 1 次", gr.GroupID, gr.RecomputeCnt)
		}
		if gr.PeakLive != procsPerGroup {
			t.Fatalf("组 %d 活动对象峰值=%d，期望 %d", gr.GroupID, gr.PeakLive, procsPerGroup)
		}
		if len(gr.PeakPerObject) != handlesPerProc {
			t.Fatalf("组 %d 跟踪对象数=%d，期望 %d", gr.GroupID, len(gr.PeakPerObject), handlesPerProc)
		}
	}
}

// 同一组追加事件时只重算该组，其它组结论原样保留。
func TestOnlyTouchedGroupRecomputed(t *testing.T) {
	sc := fixture.ScaleBuild(3, 2, 1)
	batches := fixture.ScaleBatches(sc, 3)
	eng := engine.New(sc.Objects)
	if _, err := eng.IngestBatch(batches[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.IngestBatch(batches[1]); err != nil {
		t.Fatal(err)
	}
	// 记录第二组摄入前第一组的峰值与重算次数。
	g0, ok := eng.Result(0)
	if !ok {
		t.Fatal("缺少组 0")
	}
	peakBefore := g0.PeakLive
	cntBefore := g0.RecomputeCnt

	// 再摄入第三组：组 0 不应被重算。
	if _, err := eng.IngestBatch(batches[2]); err != nil {
		t.Fatal(err)
	}
	g0Again, _ := eng.Result(0)
	if g0Again.RecomputeCnt != cntBefore {
		t.Fatalf("未触及的组 0 被重算：%d -> %d", cntBefore, g0Again.RecomputeCnt)
	}
	if g0Again.PeakLive != peakBefore {
		t.Fatalf("未触及的组 0 峰值被改变：%d -> %d", peakBefore, g0Again.PeakLive)
	}
}

// 跨组复制会把两个不相干组合并，组数下降，合并组被重算。
func TestCrossGroupDupMergesGroups(t *testing.T) {
	objects := []model.Object{
		{ID: "F1", Class: mask.ClassFile},
		{ID: "F2", Class: mask.ClassFile},
	}
	eng := engine.New(objects)

	batch1 := []model.Event{
		{ID: "M1", Kind: model.KindCreate, Proc: "PA", Slot: 1, Obj: "F1",
			Requested: mask.FileReadData},
		{ID: "M2", Kind: model.KindCreate, Proc: "PB", Slot: 1, Obj: "F2",
			Requested: mask.FileReadData},
	}
	if r, err := eng.IngestBatch(batch1); err != nil {
		t.Fatal(err)
	} else if r.TotalGroups != 2 {
		t.Fatalf("初始应有 2 个不相干组，实际=%d", r.TotalGroups)
	}

	// 一笔连接 PA 与 PB 的复制，把两个组并成一个。
	batch2 := []model.Event{
		{ID: "M3", Kind: model.KindDupSend, Proc: "PA", SrcProc: "PA", SrcSlot: 1,
			TID: "TM", Requested: mask.GenericRead},
		{ID: "M4", Kind: model.KindDupAccept, Proc: "PB", TargetProc: "PB", Slot: 2,
			TID: "TM", Obj: "F1"},
	}
	r, err := eng.IngestBatch(batch2)
	if err != nil {
		t.Fatal(err)
	}
	if r.TotalGroups != 1 {
		t.Fatalf("跨组复制后应合并为 1 组，实际=%d", r.TotalGroups)
	}
	if len(r.RecomputedGroups) != 1 {
		t.Fatalf("合并应只重算 1 个合并组，实际=%v", r.RecomputedGroups)
	}
	merged := eng.AllResults()[0]
	if merged.HasEscalation {
		t.Fatalf("合法跨组复制不应提权: %v", merged.LastReport.Defects)
	}
}
