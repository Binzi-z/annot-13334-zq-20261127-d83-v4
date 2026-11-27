// Package testutil 提供各包测试共用的确定性辅助函数。
package testutil

import (
	"testing"

	"example.invalid/local-fixture/analyzer"
	"example.invalid/local-fixture/model"
)

// TopoOrder 给出场景的一条确定性合法全序（Kahn，候选取最小 ID）。
func TopoOrder(t *testing.T, sc *model.Scenario) []model.EventID {
	t.Helper()
	adj, _, err := sc.Precedence()
	if err != nil {
		t.Fatalf("Precedence: %v", err)
	}
	indeg := map[model.EventID]int{}
	alive := map[model.EventID]bool{}
	for _, e := range sc.Events {
		indeg[e.ID] = 0
		alive[e.ID] = true
	}
	for _, tos := range adj {
		for _, to := range tos {
			indeg[to]++
		}
	}
	var order []model.EventID
	for len(order) < len(sc.Events) {
		var ready []model.EventID
		for id := range alive {
			if indeg[id] == 0 {
				ready = append(ready, id)
			}
		}
		if len(ready) == 0 {
			t.Fatal("偏序有环")
		}
		pick := ready[0]
		for _, id := range ready[1:] {
			if id < pick {
				pick = id
			}
		}
		order = append(order, pick)
		delete(alive, pick)
		for _, to := range adj[pick] {
			indeg[to]--
		}
	}
	return order
}

// DefectAt 判断报告里是否在指定事件上出现指定缺陷。
func DefectAt(rep *analyzer.Report, id model.EventID, kind analyzer.DefectKind) bool {
	for _, d := range rep.Defects {
		if d.EventID == id && d.Kind == kind {
			return true
		}
	}
	return false
}

// HasDefect 判断报告里是否出现指定类别的缺陷。
func HasDefect(rep *analyzer.Report, kind analyzer.DefectKind) bool {
	for _, d := range rep.Defects {
		if d.Kind == kind {
			return true
		}
	}
	return false
}
