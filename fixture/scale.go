package fixture

import (
	"fmt"

	"example.invalid/local-fixture/mask"
	"example.invalid/local-fixture/model"
)

// ScaleBuild 构造跨多个不相干进程组的合成场景。
//
// groups 个组彼此没有 spawn / dup 连接，因此是独立连通分量；每组内
// procsPerGroup 个进程，每个进程创建并复制 handlesPerProc 个句柄。
// 返回的场景可直接喂给 engine 做“只重算受影响组”的规模检查。
func ScaleBuild(groups, procsPerGroup, handlesPerProc int) *model.Scenario {
	var objects []model.Object
	var events []model.Event
	classes := []mask.Class{mask.ClassFile, mask.ClassEvent, mask.ClassProcess, mask.ClassThread, mask.ClassSection}

	for g := 0; g < groups; g++ {
		gid := byte('A' + g%26)
		groupTag := fmt.Sprintf("G%c", gid)
		for h := 0; h < handlesPerProc; h++ {
			objID := model.ObjectID(fmt.Sprintf("%s-O%d", groupTag, h))
			objects = append(objects, model.Object{ID: objID, Class: classes[h%len(classes)]})

			// 每个对象在组内首个进程创建，再沿组内进程链复制移交。
			firstProc := model.ProcessID(fmt.Sprintf("%s-P0", groupTag))
			createID := model.EventID(fmt.Sprintf("%s-C%d", groupTag, h))
			events = append(events, model.Event{
				ID: createID, Kind: model.KindCreate, Proc: firstProc,
				Slot: model.Slot(h + 1), Obj: objID,
				Requested: mask.GenericRead | mask.GenericWrite,
			})

			for p := 1; p < procsPerGroup; p++ {
				srcProc := model.ProcessID(fmt.Sprintf("%s-P%d", groupTag, p-1))
				dstProc := model.ProcessID(fmt.Sprintf("%s-P%d", groupTag, p))
				tid := fmt.Sprintf("%s-T%d-%d", groupTag, h, p)
				sendID := model.EventID(fmt.Sprintf("%s-S%d-%d", groupTag, h, p))
				acceptID := model.EventID(fmt.Sprintf("%s-A%d-%d", groupTag, h, p))
				events = append(events,
					model.Event{
						ID: sendID, Kind: model.KindDupSend, Proc: srcProc, SrcProc: srcProc,
						SrcSlot: model.Slot(h + 1), TID: tid, Requested: mask.GenericRead,
					},
					model.Event{
						ID: acceptID, Kind: model.KindDupAccept, Proc: dstProc, TargetProc: dstProc,
						Slot: model.Slot(h + 1), TID: tid, Obj: objID,
					},
				)
			}
		}
	}
	return &model.Scenario{
		Name:    fmt.Sprintf("scale-%d-groups", groups),
		Objects: objects,
		Events:  events,
	}
}

// ScaleBatches 把 ScaleBuild 的事件按“每次只动一个组”切成多个批次，
// 用来验证增量引擎每批只重算一个组、其它组峰值保持不变。
func ScaleBatches(sc *model.Scenario, groups int) [][]model.Event {
	batches := make([][]model.Event, groups)
	for _, ev := range sc.Events {
		// 事件 ID 形如 Gx-...，第二个字符即组标识。
		if len(ev.ID) < 2 {
			continue
		}
		idx := int(ev.ID[1] - 'A')
		if idx < 0 || idx >= groups {
			continue
		}
		batches[idx] = append(batches[idx], ev)
	}
	return batches
}
