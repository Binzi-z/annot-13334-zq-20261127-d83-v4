// Package analyzer 是确定性的单条全序重放器。
//
// 给定一个场景与一条满足偏序的事件全序（线性化），Replay 逐步推进合成
// 句柄表并记录缺陷。它不做任何枚举，也不打开真实句柄：所有状态都是
// 普通的 Go map / 结构体。偏序分类器（classifier）与独立枚举 oracle
// 都建立在本包的单步语义 Step 之上，保证三者对“同一条顺序”的判定一致。
package analyzer

import (
	"fmt"
	"sort"
	"strings"

	"example.invalid/local-fixture/mask"
	"example.invalid/local-fixture/model"
)

// DefectKind 是缺陷类别。
type DefectKind uint8

const (
	DefectUnknown DefectKind = iota
	// DefectPrivilegeEscalation 声称/落槽的掩码超出该移交路径允许的交集。
	DefectPrivilegeEscalation
	// DefectStaleGeneration 引用了槽位的旧代数（槽已被复用）。
	DefectStaleGeneration
	// DefectSlotOccupied 槽位仍被占用却被重新创建/承接，未先关闭。
	DefectSlotOccupied
	// DefectUnknownHandle 引用了不存在的句柄槽。
	DefectUnknownHandle
	// DefectObjectMismatch 同号不同对象：事件声明的对象身份与槽内不符。
	DefectObjectMismatch
	// DefectTypeMismatch 同位不同类型：槽内对象类别与事件预期不符。
	DefectTypeMismatch
	// DefectNotInheritable 无继承权限的别名被用于继承。
	DefectNotInheritable
	// DefectNoParentage 继承缺少父子生成关系，或子进程尚未生成。
	DefectNoParentage
	// DefectProcessExited 事件落在已退出的进程上（晚到退出的连带效应）。
	DefectProcessExited
	// DefectDoubleExit 退出事件本身晚到：进程早已退出。
	DefectDoubleExit
	// DefectUnknownObject 引用了场景里不存在的合成对象。
	DefectUnknownObject
	// DefectDanglingTransfer 复制端找不到配对的发送记录。
	DefectDanglingTransfer
)

// String 返回缺陷类别短名。
func (k DefectKind) String() string {
	switch k {
	case DefectPrivilegeEscalation:
		return "privilege-escalation"
	case DefectStaleGeneration:
		return "stale-generation"
	case DefectSlotOccupied:
		return "slot-occupied"
	case DefectUnknownHandle:
		return "unknown-handle"
	case DefectObjectMismatch:
		return "object-mismatch"
	case DefectTypeMismatch:
		return "type-mismatch"
	case DefectNotInheritable:
		return "not-inheritable"
	case DefectNoParentage:
		return "no-parentage"
	case DefectProcessExited:
		return "process-exited"
	case DefectDoubleExit:
		return "double-exit"
	case DefectUnknownObject:
		return "unknown-object"
	case DefectDanglingTransfer:
		return "dangling-transfer"
	default:
		return "unknown-defect"
	}
}

// Defect 是一条重放中观察到的缺陷。
type Defect struct {
	EventID model.EventID
	Kind    DefectKind
	Message string
	// Escalation 为 true 表示这是“多拿权限”类违规；false 表示安全/活性缺陷。
	Escalation bool
}

func (d Defect) String() string {
	return fmt.Sprintf("[%s] @%s %s", d.Kind, d.EventID, d.Message)
}

// Handle 是句柄表项：槽号与代数之外，单独记住对象身份与独立路径。
type Handle struct {
	Slot        model.Slot
	Gen         model.Gen
	Object      model.ObjectID
	Class       mask.Class
	Granted     mask.Mask
	Inheritable bool
	// Path 是该句柄独占的移交路径（事件 ID 序列），不同路径的权位
	// 绝不拼给同一个句柄。
	Path []model.EventID
}

// procState 是单个合成进程的运行态。
type procState struct {
	id      model.ProcessID
	exited  bool
	parent  model.ProcessID
	childOf map[model.ProcessID]bool // 自己生成过的子进程
	handles map[model.Slot]*Handle
}

// transfer 是一笔复制移交在发送端留下的记录，等待承接端配对。
type transfer struct {
	tid       string
	srcProc   model.ProcessID
	src       *Handle
	requested mask.Mask
	sendEvent model.EventID
}

// Machine 是可单步推进的重放机。字段在包内公开，供分类器复用。
type Machine struct {
	scenario *model.Scenario
	procs    map[model.ProcessID]*procState
	// nextGen 记录每个进程每个槽位的下一个代数（首次占用为第 1 代）。
	nextGen map[model.ProcessID]map[model.Slot]model.Gen
	pending map[string]*transfer
	objects map[model.ObjectID]model.Object
	// refcount 按对象身份统计当前被引用数，0 即不再活动。
	refcount map[model.ObjectID]int
	// peak 记录每个对象曾经达到的最大活动引用数（活动对象峰值）。
	peak map[model.ObjectID]int
	// pathBits 是“独立移交路径”审计矩阵：
	// 对象 -> 句柄身份(槽号#代数@进程) -> 该路径实际交付的权位。
	pathBits map[model.ObjectID]map[string]mask.Mask
	defects  []Defect
}

// NewMachine 构造一台绑定到场景的空重放机。
func NewMachine(sc *model.Scenario) *Machine {
	objs := map[model.ObjectID]model.Object{}
	for _, o := range sc.Objects {
		objs[o.ID] = o
	}
	return &Machine{
		scenario: sc,
		procs:    map[model.ProcessID]*procState{},
		nextGen:  map[model.ProcessID]map[model.Slot]model.Gen{},
		pending:  map[string]*transfer{},
		objects:  objs,
		refcount: map[model.ObjectID]int{},
		peak:     map[model.ObjectID]int{},
		pathBits: map[model.ObjectID]map[string]mask.Mask{},
	}
}

// ensureProc 取得或惰性创建进程状态（事件首次提及即视为进程已存在）。
func (m *Machine) ensureProc(id model.ProcessID) *procState {
	if id == "" {
		return nil
	}
	p, ok := m.procs[id]
	if !ok {
		p = &procState{id: id, childOf: map[model.ProcessID]bool{}, handles: map[model.Slot]*Handle{}}
		m.procs[id] = p
		m.nextGen[id] = map[model.Slot]model.Gen{}
	}
	return p
}

// resolve 把 (槽号, 代数通配) 解析为确切句柄；gen==0 表示当前代。
func (m *Machine) resolve(p *procState, slot model.Slot, gen model.Gen) (*Handle, DefectKind) {
	h, ok := p.handles[slot]
	if !ok {
		return nil, DefectUnknownHandle
	}
	if gen != 0 && gen != h.Gen {
		return nil, DefectStaleGeneration
	}
	return h, DefectUnknown
}

func (m *Machine) defect(e *model.Event, kind DefectKind, format string, args ...any) {
	m.defects = append(m.defects, Defect{
		EventID:    e.ID,
		Kind:       kind,
		Message:    fmt.Sprintf(format, args...),
		Escalation: kind == DefectPrivilegeEscalation,
	})
}

// retain 增加对象引用并刷新活动峰值。
func (m *Machine) retain(id model.ObjectID) {
	m.refcount[id]++
	if m.refcount[id] > m.peak[id] {
		m.peak[id] = m.refcount[id]
	}
}

// release 减少对象引用；不会变成负数。
func (m *Machine) release(id model.ObjectID) {
	if m.refcount[id] > 0 {
		m.refcount[id]--
	}
}

// handleID 给句柄一个跨进程稳定的身份字符串，用于路径矩阵。
func handleID(p model.ProcessID, h *Handle) string {
	return fmt.Sprintf("%s:h%d#g%d", p, h.Slot, h.Gen)
}

// recordPath 把一条独立移交路径交付的权位记入审计矩阵。
func (m *Machine) recordPath(hid string, h *Handle, bits mask.Mask) {
	byObj, ok := m.pathBits[h.Object]
	if !ok {
		byObj = map[string]mask.Mask{}
		m.pathBits[h.Object] = byObj
	}
	// 同一句柄只会沿一条路径落槽一次；若重复出现则取交集，绝不并集。
	if prev, ok := byObj[hid]; ok {
		byObj[hid] = prev & bits
	} else {
		byObj[hid] = bits
	}
}

// Step 推进一个事件，返回是否产生了至少一条缺陷。
func (m *Machine) Step(e *model.Event) bool {
	before := len(m.defects)
	switch e.Kind {
	case model.KindCreate:
		m.stepCreate(e)
	case model.KindClose:
		m.stepClose(e)
	case model.KindSpawn:
		m.stepSpawn(e)
	case model.KindSetFlag:
		m.stepSetFlag(e)
	case model.KindDupSend:
		m.stepDupSend(e)
	case model.KindDupAccept:
		m.stepDupAccept(e)
	case model.KindInherit:
		m.stepInherit(e)
	case model.KindExit:
		m.stepExit(e)
	default:
		m.defect(e, DefectUnknown, "未知事件类型")
	}
	return len(m.defects) > before
}

func (m *Machine) stepCreate(e *model.Event) {
	p := m.ensureProc(e.Proc)
	if p.exited {
		m.defect(e, DefectProcessExited, "进程 %s 已退出，不能在槽 h%d 创建句柄", e.Proc, e.Slot)
		return
	}
	obj, ok := m.objects[e.Obj]
	if !ok {
		m.defect(e, DefectUnknownObject, "对象 %s 不在合成对象表中", e.Obj)
		return
	}
	if existing, occupied := p.handles[e.Slot]; occupied {
		if e.Gen != 0 && e.Gen != existing.Gen {
			m.defect(e, DefectStaleGeneration, "槽 h%d 当前是第 %d 代，事件引用第 %d 代", e.Slot, existing.Gen, e.Gen)
			return
		}
		m.defect(e, DefectSlotOccupied, "槽 h%d 仍被第 %d 代句柄占用，需先关闭", e.Slot, existing.Gen)
		return
	}
	gen := m.nextGen[p.id][e.Slot] + 1
	m.nextGen[p.id][e.Slot] = gen
	granted := mask.Apply(obj.Class, e.Requested)
	if e.Claimed != 0 && !mask.IsSubset(e.Claimed, granted) {
		m.defect(e, DefectPrivilegeEscalation,
			"创建声称 %s，超出类别上限交集 %s（对象 %s/%s）",
			e.Claimed, granted, obj.ID, obj.Class)
	}
	h := &Handle{
		Slot: e.Slot, Gen: gen, Object: obj.ID, Class: obj.Class,
		Granted: granted, Inheritable: false, Path: []model.EventID{e.ID},
	}
	p.handles[e.Slot] = h
	m.retain(obj.ID)
	m.recordPath(handleID(p.id, h), h, granted)
}

func (m *Machine) stepClose(e *model.Event) {
	p := m.ensureProc(e.Proc)
	if p.exited {
		m.defect(e, DefectProcessExited, "进程 %s 已退出，关闭事件晚到", e.Proc)
		return
	}
	h, kind := m.resolve(p, e.Slot, e.Gen)
	if kind != DefectUnknown {
		m.defect(e, kind, "进程 %s 关闭 h%d（请求第 %s 代）失败：%s", e.Proc, e.Slot, genOrCurrent(e.Gen), kind)
		return
	}
	delete(p.handles, e.Slot)
	m.release(h.Object)
}

func (m *Machine) stepSpawn(e *model.Event) {
	parent := m.ensureProc(e.Proc)
	if parent.exited {
		m.defect(e, DefectProcessExited, "父进程 %s 已退出仍生成子进程 %s", e.Proc, e.Child)
	}
	child := m.ensureProc(e.Child)
	if child.exited {
		m.defect(e, DefectDoubleExit, "子进程 %s 在生成前已退出", e.Child)
	}
	if child.parent != "" && child.parent != e.Proc {
		m.defect(e, DefectNoParentage, "子进程 %s 已有父进程 %s，又被 %s 生成", e.Child, child.parent, e.Proc)
	}
	child.parent = e.Proc
	parent.childOf[e.Child] = true
}

func (m *Machine) stepSetFlag(e *model.Event) {
	p := m.ensureProc(e.Proc)
	if p.exited {
		m.defect(e, DefectProcessExited, "进程 %s 已退出，不能修改继承标志", e.Proc)
		return
	}
	h, kind := m.resolve(p, e.Slot, e.Gen)
	if kind != DefectUnknown {
		m.defect(e, kind, "设置继承标志时解析句柄失败：%s", kind)
		return
	}
	h.Inheritable = *e.Inherit
}

func (m *Machine) stepDupSend(e *model.Event) {
	src := m.ensureProc(e.SrcProc)
	if src.exited {
		m.defect(e, DefectProcessExited, "源进程 %s 已退出，无法读取复制源", e.SrcProc)
		return
	}
	h, kind := m.resolve(src, e.SrcSlot, e.SrcGen)
	if kind != DefectUnknown {
		m.defect(e, kind, "复制发送端解析源句柄 %s/h%d 失败：%s", e.SrcProc, e.SrcSlot, kind)
		return
	}
	m.pending[e.TID] = &transfer{
		tid: e.TID, srcProc: e.SrcProc, src: h,
		requested: e.Requested, sendEvent: e.ID,
	}
}

func (m *Machine) stepDupAccept(e *model.Event) {
	t, ok := m.pending[e.TID]
	if !ok {
		m.defect(e, DefectDanglingTransfer, "承接端找不到 TID=%s 的发送记录", e.TID)
		return
	}
	dst := m.ensureProc(e.TargetProc)
	if dst.exited {
		m.defect(e, DefectProcessExited, "目标进程 %s 已退出，无法承接句柄", e.TargetProc)
		return
	}
	src := t.src
	// 复制授权 = 类别上限 ∩ 源句柄权限 ∩ 申请掩码（generic 先展开）。
	ceiling := mask.Apply(src.Class, t.requested) & src.Granted
	if e.Claimed != 0 && !mask.IsSubset(e.Claimed, ceiling) {
		m.defect(e, DefectPrivilegeEscalation,
			"复制承接声称 %s，超出交集上限 %s（源 %s/h%d#g%d 持有 %s）",
			e.Claimed, ceiling, t.srcProc, src.Slot, src.Gen, src.Granted)
	}
	// 同号不同对象 / 同位不同类型的交叉校验。
	if e.Obj != "" && e.Obj != src.Object {
		m.defect(e, DefectObjectMismatch, "承接声明对象 %s 与源路径对象 %s 不符", e.Obj, src.Object)
	}
	if e.Obj != "" {
		if declared, ok := m.objects[e.Obj]; ok && declared.Class != src.Class {
			m.defect(e, DefectTypeMismatch,
				"承接声明对象 %s 类别 %s 与源路径对象 %s 类别 %s 不符（同位不同类型）",
				e.Obj, declared.Class, src.Object, src.Class)
		}
	}
	if existing, occupied := dst.handles[e.Slot]; occupied {
		if e.Gen != 0 && e.Gen != existing.Gen {
			m.defect(e, DefectStaleGeneration, "目标槽 h%d 当前第 %d 代，事件引用第 %d 代", e.Slot, existing.Gen, e.Gen)
			return
		}
		m.defect(e, DefectSlotOccupied, "目标槽 h%d 仍被占用（对象 %s）", e.Slot, existing.Object)
		return
	}
	gen := m.nextGen[dst.id][e.Slot] + 1
	m.nextGen[dst.id][e.Slot] = gen
	h := &Handle{
		Slot: e.Slot, Gen: gen, Object: src.Object, Class: src.Class,
		Granted: ceiling, Inheritable: false,
		Path: append(append([]model.EventID{}, src.Path...), t.sendEvent, e.ID),
	}
	dst.handles[e.Slot] = h
	m.retain(src.Object)
	m.recordPath(handleID(dst.id, h), h, ceiling)
}

func (m *Machine) stepInherit(e *model.Event) {
	parent := m.ensureProc(e.Proc)
	child := m.ensureProc(e.Child)
	if parent.exited || child.exited {
		m.defect(e, DefectProcessExited, "继承时父=%s 或子=%s 已退出", e.Proc, e.Child)
		return
	}
	if !parent.childOf[e.Child] {
		m.defect(e, DefectNoParentage, "缺少 %s -> %s 的父子生成关系，不能继承", e.Proc, e.Child)
		return
	}
	src, kind := m.resolve(parent, e.Slot, e.Gen)
	if kind != DefectUnknown {
		m.defect(e, kind, "继承解析父句柄 h%d 失败：%s", e.Slot, kind)
		return
	}
	if !src.Inheritable {
		m.defect(e, DefectNotInheritable,
			"别名 %s/h%d#g%d（对象 %s）当时不可继承，继承被拒",
			e.Proc, src.Slot, src.Gen, src.Object)
		return
	}
	// 继承不引入新权位：默认原样继承；若给了申请掩码则只收窄。
	ceiling := src.Granted
	if e.Requested != 0 {
		ceiling = ceiling & mask.Apply(src.Class, e.Requested)
	}
	if e.Claimed != 0 && !mask.IsSubset(e.Claimed, ceiling) {
		m.defect(e, DefectPrivilegeEscalation,
			"继承声称 %s，超出父句柄路径上限 %s（对象 %s）", e.Claimed, ceiling, src.Object)
	}
	if e.Obj != "" && e.Obj != src.Object {
		m.defect(e, DefectObjectMismatch, "继承声明对象 %s 与父句柄对象 %s 不符", e.Obj, src.Object)
	}
	if e.Obj != "" {
		if declared, ok := m.objects[e.Obj]; ok && declared.Class != src.Class {
			m.defect(e, DefectTypeMismatch,
				"继承声明对象 %s 类别 %s 与父句柄对象 %s 类别 %s 不符（同位不同类型）",
				e.Obj, declared.Class, src.Object, src.Class)
		}
	}
	if existing, occupied := child.handles[e.Slot]; occupied {
		if e.Gen != 0 && e.Gen != existing.Gen {
			m.defect(e, DefectStaleGeneration, "子槽 h%d 当前第 %d 代，事件引用第 %d 代", e.Slot, existing.Gen, e.Gen)
			return
		}
		m.defect(e, DefectSlotOccupied, "子进程槽 h%d 已被占用", e.Slot)
		return
	}
	gen := m.nextGen[child.id][e.Slot] + 1
	m.nextGen[child.id][e.Slot] = gen
	h := &Handle{
		Slot: e.Slot, Gen: gen, Object: src.Object, Class: src.Class,
		Granted: ceiling, Inheritable: false,
		Path: append(append([]model.EventID{}, src.Path...), e.ID),
	}
	child.handles[e.Slot] = h
	m.retain(src.Object)
	id := handleID(child.id, h)
	m.recordPath(id, h, ceiling)
}

func (m *Machine) stepExit(e *model.Event) {
	p := m.ensureProc(e.Proc)
	if p.exited {
		m.defect(e, DefectDoubleExit, "进程 %s 的退出事件晚到：它早已退出", e.Proc)
		return
	}
	p.exited = true
	// 退出关闭该进程全部句柄，按槽号确定性顺序释放。
	slots := make([]model.Slot, 0, len(p.handles))
	for s := range p.handles {
		slots = append(slots, s)
	}
	sort.Slice(slots, func(i, j int) bool { return slots[i] < slots[j] })
	for _, s := range slots {
		m.release(p.handles[s].Object)
	}
	p.handles = map[model.Slot]*Handle{}
}

// Report 是一条全序重放的结果。
type Report struct {
	Order         []model.EventID
	Defects       []Defect
	Peak          map[model.ObjectID]int // 每对象活动引用峰值
	LiveRefs      map[model.ObjectID]int // 收尾时仍活动的引用数
	LiveObjects   int                    // 收尾时引用数 > 0 的对象数
	HasEscalation bool
}

// Replay 按给定全序重放整个场景。order 为事件 ID 的一个排列。
func Replay(sc *model.Scenario, order []model.EventID) *Report {
	idx := map[model.EventID]*model.Event{}
	for i := range sc.Events {
		idx[sc.Events[i].ID] = &sc.Events[i]
	}
	m := NewMachine(sc)
	for _, id := range order {
		e, ok := idx[id]
		if !ok {
			m.defects = append(m.defects, Defect{EventID: id, Kind: DefectUnknown, Message: "顺序引用未知事件"})
			continue
		}
		m.Step(e)
	}
	m.AuditPathIndependence()
	return m.report(order)
}

// AuditPathIndependence 在重放收尾做“独立移交路径”审计。
//
// 对同一对象，每个存活句柄持有的权位必须能由它自己那条路径交付，
// 不同路径上的权位不允许拼给同一句柄。这里做两项互补检查：
//
//  1. 每个存活句柄必须在路径矩阵里有且仅有一个独立条目（防止身份键
//     把两条路径塌缩成同一个句柄）；
//  2. 句柄持有权位必须是其自身路径交付权位的子集（防止并集拼位）。
func (m *Machine) AuditPathIndependence() {
	pids := make([]model.ProcessID, 0, len(m.procs))
	for pid := range m.procs {
		pids = append(pids, pid)
	}
	sort.Slice(pids, func(i, j int) bool { return string(pids[i]) < string(pids[j]) })
	for _, pid := range pids {
		p := m.procs[pid]
		slots := make([]model.Slot, 0, len(p.handles))
		for s := range p.handles {
			slots = append(slots, s)
		}
		sort.Slice(slots, func(i, j int) bool { return slots[i] < slots[j] })
		for _, s := range slots {
			h := p.handles[s]
			id := handleID(pid, h)
			byObj, ok := m.pathBits[h.Object]
			if !ok {
				m.pathDefect(h, id, 0, "路径矩阵缺少该对象的任何独立路径条目")
				continue
			}
			delivered, ok := byObj[id]
			if !ok {
				m.pathDefect(h, id, 0, "路径矩阵缺少该句柄的独立路径条目（身份键可能塌缩）")
				continue
			}
			if !mask.IsSubset(h.Granted, delivered) {
				m.pathDefect(h, id, delivered,
					"句柄持有权位超出其独立移交路径的交付（疑似拼入其它路径权位）")
			}
		}
	}
}

// pathDefect 记录一条独立路径审计缺陷。
func (m *Machine) pathDefect(h *Handle, id string, delivered mask.Mask, reason string) {
	m.defects = append(m.defects, Defect{
		EventID: h.Path[len(h.Path)-1],
		Kind:    DefectPrivilegeEscalation,
		Message: fmt.Sprintf("%s：句柄 %s 持有 %s，路径交付 %s",
			reason, id, h.Granted, delivered),
		Escalation: true,
	})
}

// Clone 深拷贝重放机，供偏序分类器在分支探索时各自推进互不干扰。
func (m *Machine) Clone() *Machine {
	c := &Machine{
		scenario: m.scenario,
		procs:    map[model.ProcessID]*procState{},
		nextGen:  map[model.ProcessID]map[model.Slot]model.Gen{},
		pending:  map[string]*transfer{},
		objects:  m.objects, // 只读，共享安全
		refcount: map[model.ObjectID]int{},
		peak:     map[model.ObjectID]int{},
		pathBits: map[model.ObjectID]map[string]mask.Mask{},
		defects:  append([]Defect{}, m.defects...),
	}
	for pid, p := range m.procs {
		np := &procState{
			id: p.id, exited: p.exited, parent: p.parent,
			childOf: map[model.ProcessID]bool{},
			handles: map[model.Slot]*Handle{},
		}
		for k, v := range p.childOf {
			np.childOf[k] = v
		}
		for s, h := range p.handles {
			nh := *h
			nh.Path = append([]model.EventID{}, h.Path...)
			np.handles[s] = &nh
		}
		c.procs[pid] = np
	}
	for pid, sm := range m.nextGen {
		ns := map[model.Slot]model.Gen{}
		for s, g := range sm {
			ns[s] = g
		}
		c.nextGen[pid] = ns
	}
	for t, x := range m.pending {
		c.pending[t] = &transfer{
			tid: x.tid, srcProc: x.srcProc, src: x.src,
			requested: x.requested, sendEvent: x.sendEvent,
		}
	}
	for o, n := range m.refcount {
		c.refcount[o] = n
	}
	for o, n := range m.peak {
		c.peak[o] = n
	}
	for o, hm := range m.pathBits {
		nh := map[string]mask.Mask{}
		for id, b := range hm {
			nh[id] = b
		}
		c.pathBits[o] = nh
	}
	return c
}

func (m *Machine) report(order []model.EventID) *Report {
	rep := &Report{
		Order:    append([]model.EventID{}, order...),
		Peak:     map[model.ObjectID]int{},
		LiveRefs: map[model.ObjectID]int{},
	}
	for id, p := range m.peak {
		rep.Peak[id] = p
	}
	live := 0
	for id, n := range m.refcount {
		rep.LiveRefs[id] = n
		if n > 0 {
			live++
		}
	}
	rep.LiveObjects = live
	rep.Defects = append([]Defect{}, m.defects...)
	for _, d := range m.defects {
		if d.Escalation {
			rep.HasEscalation = true
			break
		}
	}
	return rep
}

// Fingerprint 返回机器状态的确定性指纹，供分类器做状态集合去重。
// 仅依赖当前机器状态，不依赖到达该状态的路径。
func (m *Machine) Fingerprint() string {
	var b strings.Builder
	pids := make([]string, 0, len(m.procs))
	for id := range m.procs {
		pids = append(pids, string(id))
	}
	sort.Strings(pids)
	for _, pid := range pids {
		p := m.procs[model.ProcessID(pid)]
		fmt.Fprintf(&b, "P %s exited=%v parent=%s|", pid, p.exited, p.parent)
		slots := make([]model.Slot, 0, len(p.handles))
		for s := range p.handles {
			slots = append(slots, s)
		}
		sort.Slice(slots, func(i, j int) bool { return slots[i] < slots[j] })
		for _, s := range slots {
			h := p.handles[s]
			fmt.Fprintf(&b, " h%d#g%d obj=%s cls=%s grant=%x inh=%v path=%v|",
				h.Slot, h.Gen, h.Object, h.Class, uint32(h.Granted), h.Inheritable, h.Path)
		}
		b.WriteString(";")
	}
	tids := make([]string, 0, len(m.pending))
	for t := range m.pending {
		tids = append(tids, t)
	}
	sort.Strings(tids)
	for _, t := range tids {
		x := m.pending[t]
		fmt.Fprintf(&b, "T %s src=%s h=%d#g%d req=%x|", t, x.srcProc, x.src.Slot, x.src.Gen, uint32(x.requested))
	}
	objs := make([]string, 0, len(m.refcount))
	for o := range m.refcount {
		objs = append(objs, string(o))
	}
	sort.Strings(objs)
	for _, o := range objs {
		fmt.Fprintf(&b, "R %s=%d peak=%d|", o, m.refcount[model.ObjectID(o)], m.peak[model.ObjectID(o)])
	}
	// 缺陷也进入指纹：缺陷集合不同即视为不同状态（保证分类器不丢违规分支）。
	dkeys := make([]string, 0, len(m.defects))
	for _, d := range m.defects {
		dkeys = append(dkeys, string(d.EventID)+":"+d.Kind.String())
	}
	sort.Strings(dkeys)
	b.WriteString("D")
	for _, d := range dkeys {
		b.WriteString(" " + d)
	}
	return b.String()
}

// Defects 返回当前累计缺陷（分类器复用）。
func (m *Machine) Defects() []Defect { return append([]Defect{}, m.defects...) }

// HasEscalation 判断当前是否已出现“多拿权限”类提权缺陷。
func (m *Machine) HasEscalation() bool {
	for _, d := range m.defects {
		if d.Escalation {
			return true
		}
	}
	return false
}

// Snapshot 产出当前机器状态的报告快照（不要求已走完整个场景）。
func (m *Machine) Snapshot() *Report {
	return m.report(nil)
}

// Peak 返回活动峰值快照。
func (m *Machine) Peak() map[model.ObjectID]int {
	out := map[model.ObjectID]int{}
	for k, v := range m.peak {
		out[k] = v
	}
	return out
}

// genOrCurrent 把代数通配格式化成可读串。
func genOrCurrent(g model.Gen) string {
	if g == 0 {
		return "current"
	}
	return fmt.Sprintf("%d", g)
}
