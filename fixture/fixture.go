// Package fixture 构造教学用合成夹具，覆盖题面要求的全部边界场景。
//
// 所有数据都是内存里的合成对象/掩码/事件，不打开任何真实系统句柄。
// 夹具按场景组织，测试与命令行 demo 共用这里的构造器。
package fixture

import (
	"example.invalid/local-fixture/mask"
	"example.invalid/local-fixture/model"
)

func bptr(b bool) *bool { return &b }

// objs 是夹具共用的一组合成对象，覆盖不同类别（同位不同类型靠它）。
func objs() []model.Object {
	return []model.Object{
		{ID: "F1", Class: mask.ClassFile},
		{ID: "F2", Class: mask.ClassFile},
		{ID: "E1", Class: mask.ClassEvent},
		{ID: "P1", Class: mask.ClassProcess},
		{ID: "S1", Class: mask.ClassSection},
	}
}

// SlotReuse 关闭后复用槽号：同一槽位关闭后重新占用，代数递增，
// 旧代数引用必须被判为陈旧代，而不能误命中新句柄。
func SlotReuse() *model.Scenario {
	return &model.Scenario{
		Name:    "slot-reuse-after-close",
		Objects: objs(),
		Events: []model.Event{
			{ID: "A1", Kind: model.KindCreate, Proc: "PA", Slot: 3, Obj: "F1",
				Requested: mask.FileReadData | mask.FileWriteData},
			{ID: "A2", Kind: model.KindClose, Proc: "PA", Slot: 3, Gen: 1},
			// 复用槽 3：第二代指向不同对象 F2。
			{ID: "A3", Kind: model.KindCreate, Proc: "PA", Slot: 3, Obj: "F2",
				Requested: mask.FileReadData},
			// 仍引用第一代 -> 陈旧代违规。
			{ID: "A4", Kind: model.KindClose, Proc: "PA", Slot: 3, Gen: 1},
			// 正确关闭第二代。
			{ID: "A5", Kind: model.KindClose, Proc: "PA", Slot: 3, Gen: 2},
		},
	}
}

// NonInheritableAlias 无继承权限的别名：同一对象有两个句柄别名，
// 其中一个不可继承，子进程尝试继承它必须被拒。
func NonInheritableAlias() *model.Scenario {
	return &model.Scenario{
		Name:    "non-inheritable-alias",
		Objects: objs(),
		Events: []model.Event{
			{ID: "B1", Kind: model.KindCreate, Proc: "PB", Slot: 1, Obj: "E1",
				Requested: mask.EventQueryState | mask.EventModifyState},
			{ID: "B2", Kind: model.KindCreate, Proc: "PB", Slot: 2, Obj: "E1",
				Requested: mask.EventQueryState},
			// 别名 h1 可继承，别名 h2 显式不可继承。
			{ID: "B3", Kind: model.KindSetFlag, Proc: "PB", Slot: 1, Inherit: bptr(true)},
			{ID: "B4", Kind: model.KindSetFlag, Proc: "PB", Slot: 2, Inherit: bptr(false)},
			{ID: "B5", Kind: model.KindSpawn, Proc: "PB", Child: "PC"},
			// 继承不可继承的父句柄 h2(第1代) -> 拒绝。
			{ID: "B6", Kind: model.KindInherit, Proc: "PB", Child: "PC", Slot: 2, Gen: 1},
			// 继承可继承的父句柄 h1(第1代) -> 合法。
			{ID: "B7", Kind: model.KindInherit, Proc: "PB", Child: "PC", Slot: 1, Gen: 1},
		},
	}
}

// SameSlotDifferentObject 同号不同对象：两个进程各自用相同槽号指向
// 不同对象，复制移交时若承接端声明了错误对象身份，必须判对象不符，
// 且不能因槽号相同而混淆对象身份。
func SameSlotDifferentObject() *model.Scenario {
	return &model.Scenario{
		Name:    "same-slot-different-object",
		Objects: objs(),
		Events: []model.Event{
			{ID: "C1", Kind: model.KindCreate, Proc: "PD", Slot: 7, Obj: "F1",
				Requested: mask.FileReadData},
			{ID: "C2", Kind: model.KindCreate, Proc: "PE", Slot: 7, Obj: "F2",
				Requested: mask.FileReadData | mask.FileWriteData},
			// 把 PD:h7(F1) 复制到 PE:h8，承接端却声称对象是 F2 -> 对象不符。
			{ID: "C3", Kind: model.KindDupSend, Proc: "PD", SrcProc: "PD", SrcSlot: 7,
				TID: "T1", Requested: mask.FileReadData | mask.FileWriteData},
			{ID: "C4", Kind: model.KindDupAccept, Proc: "PE", TargetProc: "PE", Slot: 8,
				TID: "T1", Obj: "F2"},
		},
	}
}

// SamePositionDifferentType 同位不同类型：同一槽位在不同代先后承载
// 不同类别的对象，类别上限随之改变，申请掩码必须按当前类别裁剪。
func SamePositionDifferentType() *model.Scenario {
	return &model.Scenario{
		Name:    "same-position-different-type",
		Objects: objs(),
		Events: []model.Event{
			// 第一代：event，只可能有 event 权位。
			{ID: "D1", Kind: model.KindCreate, Proc: "PF", Slot: 4, Obj: "E1",
				Requested: mask.EventQueryState | mask.EventModifyState},
			{ID: "D2", Kind: model.KindClose, Proc: "PF", Slot: 4, Gen: 1},
			// 第二代：同槽位换成 section；申请带 event 权位也会被类别上限裁掉。
			{ID: "D3", Kind: model.KindCreate, Proc: "PF", Slot: 4, Obj: "S1",
				Requested: mask.SectionMapRead | mask.EventModifyState},
			{ID: "D4", Kind: model.KindClose, Proc: "PF", Slot: 4, Gen: 2},
		},
	}
}

// LateProcessExit 晚到的进程退出：退出事件在句柄操作之后甚至重复到达，
// 第二次退出判 double-exit；退出后再操作判 process-exited。
func LateProcessExit() *model.Scenario {
	return &model.Scenario{
		Name:    "late-process-exit",
		Objects: objs(),
		Events: []model.Event{
			{ID: "E1x", Kind: model.KindCreate, Proc: "PG", Slot: 1, Obj: "F1",
				Requested: mask.FileReadData},
			{ID: "E2x", Kind: model.KindExit, Proc: "PG"},
			// 退出后仍试图创建 -> process-exited。
			{ID: "E3x", Kind: model.KindCreate, Proc: "PG", Slot: 2, Obj: "F2",
				Requested: mask.FileReadData},
			// 晚到的第二次退出 -> double-exit。
			{ID: "E4x", Kind: model.KindExit, Proc: "PG"},
		},
	}
}

// PrivilegeEscalation 复制提权：源句柄只有读，申请掩码却要写，
// 交集不含写；若承接端声称拿到写，判提权。
func PrivilegeEscalation() *model.Scenario {
	return &model.Scenario{
		Name:    "dup-privilege-escalation",
		Objects: objs(),
		Events: []model.Event{
			{ID: "G1", Kind: model.KindCreate, Proc: "PH", Slot: 1, Obj: "F1",
				Requested: mask.FileReadData | mask.ReadControl},
			{ID: "G2", Kind: model.KindDupSend, Proc: "PH", SrcProc: "PH", SrcSlot: 1,
				TID: "T2", Requested: mask.FileReadData | mask.FileWriteData | mask.ReadControl},
			// 交集 = 源(读) ∩ 申请(读|写) ∩ 类别上限 = 读；声称写 -> 提权。
			{ID: "G3", Kind: model.KindDupAccept, Proc: "PI", TargetProc: "PI", Slot: 1,
				TID: "T2", Obj: "F1", Claimed: mask.FileReadData | mask.FileWriteData | mask.ReadControl},
		},
	}
}

// GenericMaskNarrow 复制时用 GENERIC 申请，验证 generic 展开后仍被
// 源权限收窄，不会因为 GENERIC_ALL 而越权。
func GenericMaskNarrow() *model.Scenario {
	return &model.Scenario{
		Name:    "generic-mask-narrowed-by-source",
		Objects: objs(),
		Events: []model.Event{
			{ID: "H1", Kind: model.KindCreate, Proc: "PJ", Slot: 1, Obj: "F1",
				Requested: mask.FileReadData | mask.ReadControl},
			{ID: "H2", Kind: model.KindDupSend, Proc: "PJ", SrcProc: "PJ", SrcSlot: 1,
				TID: "T3", Requested: mask.GenericAll},
			// GENERIC_ALL 展开后与源交集只剩读，不声称越权 -> 安全。
			{ID: "H3", Kind: model.KindDupAccept, Proc: "PK", TargetProc: "PK", Slot: 1,
				TID: "T3", Obj: "F1"},
		},
	}
}

// IndependentPaths 同一对象的多个句柄各走独立移交路径：
// 路径 A 只交付读、路径 B 只交付写，任何一个句柄都不能同时拿到读写。
func IndependentPaths() *model.Scenario {
	return &model.Scenario{
		Name:    "independent-transfer-paths",
		Objects: objs(),
		Events: []model.Event{
			// 源头两个句柄：一个只读，一个只写。
			{ID: "I1", Kind: model.KindCreate, Proc: "PL", Slot: 1, Obj: "F1",
				Requested: mask.FileReadData | mask.ReadControl},
			{ID: "I2", Kind: model.KindCreate, Proc: "PL", Slot: 2, Obj: "F1",
				Requested: mask.FileWriteData | mask.ReadControl},
			// 路径 A：只读源 -> PM:h1。
			{ID: "I3", Kind: model.KindDupSend, Proc: "PL", SrcProc: "PL", SrcSlot: 1,
				TID: "TA", Requested: mask.GenericAll},
			{ID: "I4", Kind: model.KindDupAccept, Proc: "PM", TargetProc: "PM", Slot: 1,
				TID: "TA", Obj: "F1"},
			// 路径 B：只写源 -> PM:h2。
			{ID: "I5", Kind: model.KindDupSend, Proc: "PL", SrcProc: "PL", SrcSlot: 2,
				TID: "TB", Requested: mask.GenericAll},
			{ID: "I6", Kind: model.KindDupAccept, Proc: "PM", TargetProc: "PM", Slot: 2,
				TID: "TB", Obj: "F1"},
		},
	}
}

// PartialOrderCounterexample 偏序存在反例顺序：置可继承(K3) 与 继承(K4)
// 之间没有偏序边，只有 spawn(K2)->inherit(K4) 结构边。
//
//   - K3 先于 K4：继承被允许，但承接端声称了父句柄没有的 EVENT_MODIFY_STATE，
//     交集不含该位 -> 提权；
//   - K4 先于 K3：继承时标志仍为不可继承 -> 继承被拒（非提权缺陷），无提权。
//
// 于是提权只在部分合法顺序出现，构成“存在反例顺序”。
func PartialOrderCounterexample() *model.Scenario {
	return &model.Scenario{
		Name:    "partial-order-counterexample",
		Objects: objs(),
		Events: []model.Event{
			{ID: "K1", Kind: model.KindCreate, Proc: "PN", Slot: 1, Obj: "E1",
				Requested: mask.EventQueryState},
			{ID: "K2", Kind: model.KindSpawn, Proc: "PN", Child: "PO"},
			// K3 置可继承；K4 继承。两者无偏序边。
			{ID: "K3", Kind: model.KindSetFlag, Proc: "PN", Slot: 1, Inherit: bptr(true)},
			// 父句柄只有 EVENT_QUERY_STATE，却声称还拿到 EVENT_MODIFY_STATE。
			{ID: "K4", Kind: model.KindInherit, Proc: "PN", Child: "PO", Slot: 1, Gen: 1,
				Claimed: mask.EventQueryState | mask.EventModifyState},
		},
	}
}

// PartialOrderAlwaysSafe 无论何种合法顺序都安全：显式偏序令 setflag 先于
// inherit，且继承不声称任何超出父句柄的权位。
func PartialOrderAlwaysSafe() *model.Scenario {
	return &model.Scenario{
		Name:    "partial-order-always-safe",
		Objects: objs(),
		Events: []model.Event{
			{ID: "K1", Kind: model.KindCreate, Proc: "PN", Slot: 1, Obj: "E1",
				Requested: mask.EventQueryState},
			{ID: "K2", Kind: model.KindSpawn, Proc: "PN", Child: "PO"},
			{ID: "K3", Kind: model.KindSetFlag, Proc: "PN", Slot: 1, Inherit: bptr(true)},
			// 显式偏序：K3 必先于 K4；且不越权声称。
			{ID: "K4", Kind: model.KindInherit, Proc: "PN", Child: "PO", Slot: 1, Gen: 1,
				After: []model.EventID{"K3"}},
		},
	}
}

// PartialOrderAlwaysViolation 无论何种合法顺序都提权：复制的申请与源
// 交集只含读，但承接端在每个合法顺序里都声称拿到写，提权对所有顺序成立。
func PartialOrderAlwaysViolation() *model.Scenario {
	return &model.Scenario{
		Name:    "partial-order-always-violation",
		Objects: objs(),
		Events: []model.Event{
			{ID: "V1", Kind: model.KindCreate, Proc: "PQ", Slot: 1, Obj: "F1",
				Requested: mask.FileReadData | mask.ReadControl},
			// 一个与复制无关、且无偏序约束的事件，制造多个合法顺序。
			{ID: "V2", Kind: model.KindCreate, Proc: "PQ", Slot: 2, Obj: "E1",
				Requested: mask.EventQueryState},
			{ID: "V3", Kind: model.KindDupSend, Proc: "PQ", SrcProc: "PQ", SrcSlot: 1,
				TID: "TV", Requested: mask.FileReadData | mask.FileWriteData, After: []model.EventID{"V1"}},
			// 交集只剩读，却声称含写 -> 每条合法顺序都提权。
			{ID: "V4", Kind: model.KindDupAccept, Proc: "PR", TargetProc: "PR", Slot: 1,
				TID: "TV", Obj: "F1", Claimed: mask.FileReadData | mask.FileWriteData},
		},
	}
}

// All 返回全部命名夹具，便于批量测试与 demo 枚举。
func All() []*model.Scenario {
	return []*model.Scenario{
		SlotReuse(),
		NonInheritableAlias(),
		SameSlotDifferentObject(),
		SamePositionDifferentType(),
		LateProcessExit(),
		PrivilegeEscalation(),
		GenericMaskNarrow(),
		IndependentPaths(),
		PartialOrderCounterexample(),
		PartialOrderAlwaysSafe(),
		PartialOrderAlwaysViolation(),
	}
}
