// Package mask 定义教学模型里的访问位掩码、对象类别以及类别上限。
//
// 全部常量与映射均为合成的教学取值（灵感来自 Windows 的 ACCESS_MASK /
// GENERIC_MAPPING），不触碰任何真实系统句柄，也不依赖 syscall。
//
// 与真实 Windows 不同，本教学模型给“每个类别的每个具体权位”分配全局
// 唯一的 bit 位置：这样“与对象类别上限取交集”才能真正裁掉异类权位，
// 同位不同类型时也能按类别干净地区分。标准位与 generic 位仍沿用
// ACCESS_MASK 的高位布局，具体权位占用 bit0..15 与 bit21..26。
package mask

import "strings"

// Mask 是 32 位访问权限掩码。
type Mask uint32

// 标准访问权位（bit16..20，教学取值，对应 Windows 标准位布局）。
const (
	Delete      Mask = 0x00010000 // bit16
	ReadControl Mask = 0x00020000 // bit17
	WriteDAC    Mask = 0x00040000 // bit18
	WriteOwner  Mask = 0x00080000 // bit19
	Synchronize Mask = 0x00100000 // bit20

	StandardRequired Mask = ReadControl | WriteDAC | WriteOwner
	StandardAll      Mask = Delete | ReadControl | WriteDAC | WriteOwner | Synchronize
)

// 通用（generic）访问权位（bit28..31），必须先按对象类别映射成具体权位。
const (
	GenericAll     Mask = 0x10000000 // bit28
	GenericExecute Mask = 0x20000000 // bit29
	GenericWrite   Mask = 0x40000000 // bit30
	GenericRead    Mask = 0x80000000 // bit31
)

// genericBits 是四个 generic 位的集合，映射完成后不应残留在结果里。
const genericBits Mask = GenericAll | GenericExecute | GenericWrite | GenericRead

// 文件对象的具体权位（bit0..5，全局唯一）。
const (
	FileReadData        Mask = 0x00000001 // bit0
	FileWriteData       Mask = 0x00000002 // bit1
	FileAppendData      Mask = 0x00000004 // bit2
	FileExecute         Mask = 0x00000008 // bit3
	FileReadAttributes  Mask = 0x00000010 // bit4
	FileWriteAttributes Mask = 0x00000020 // bit5
)

// 事件对象（event）的具体权位（bit6..7）。
const (
	EventQueryState  Mask = 0x00000040 // bit6
	EventModifyState Mask = 0x00000080 // bit7
)

// 进程对象的具体权位（bit8..12）。
const (
	ProcessTerminate        Mask = 0x00000100 // bit8
	ProcessVMRead           Mask = 0x00000200 // bit9
	ProcessVMWrite          Mask = 0x00000400 // bit10
	ProcessDupHandle        Mask = 0x00000800 // bit11
	ProcessQueryInformation Mask = 0x00001000 // bit12
)

// 线程对象的具体权位（bit13..15、bit21）。
const (
	ThreadTerminate     Mask = 0x00002000 // bit13
	ThreadSuspendResume Mask = 0x00004000 // bit14
	ThreadGetContext    Mask = 0x00008000 // bit15
	ThreadSetContext    Mask = 0x00200000 // bit21
)

// 节（section）对象的具体权位（bit22..26）。
const (
	SectionQuery      Mask = 0x00400000 // bit22
	SectionMapWrite   Mask = 0x00800000 // bit23
	SectionMapRead    Mask = 0x01000000 // bit24
	SectionMapExecute Mask = 0x02000000 // bit25
	SectionExtendSize Mask = 0x04000000 // bit26
)

// Class 标识合成对象类别。
type Class uint8

const (
	ClassUnknown Class = iota
	ClassFile
	ClassEvent
	ClassProcess
	ClassThread
	ClassSection
)

// String 返回类别的可读名称。
func (c Class) String() string {
	switch c {
	case ClassFile:
		return "file"
	case ClassEvent:
		return "event"
	case ClassProcess:
		return "process"
	case ClassThread:
		return "thread"
	case ClassSection:
		return "section"
	default:
		return "unknown"
	}
}

// genericMapping 是某一类别的 GENERIC_* 展开表。
type genericMapping struct {
	read    Mask
	write   Mask
	execute Mask
	all     Mask
}

// mappings 按类别给出 generic 映射（教学合成值）。
var mappings = map[Class]genericMapping{
	ClassFile: {
		read:    ReadControl | Synchronize | FileReadData | FileReadAttributes | FileExecute,
		write:   ReadControl | Synchronize | FileWriteData | FileWriteAttributes | FileAppendData,
		execute: ReadControl | Synchronize | FileExecute | FileReadAttributes,
		all:     StandardAll | FileReadData | FileWriteData | FileAppendData | FileExecute | FileReadAttributes | FileWriteAttributes,
	},
	ClassEvent: {
		read:    ReadControl | Synchronize | EventQueryState,
		write:   ReadControl | Synchronize | EventModifyState,
		execute: ReadControl | Synchronize,
		all:     StandardAll | EventQueryState | EventModifyState,
	},
	ClassProcess: {
		read:    ReadControl | Synchronize | ProcessQueryInformation,
		write:   ReadControl | Synchronize | ProcessVMWrite | ProcessDupHandle,
		execute: ReadControl | Synchronize | ProcessTerminate,
		all:     StandardAll | ProcessTerminate | ProcessVMRead | ProcessVMWrite | ProcessDupHandle | ProcessQueryInformation,
	},
	ClassThread: {
		read:    ReadControl | ThreadGetContext,
		write:   ReadControl | ThreadSetContext,
		execute: ReadControl | Synchronize | ThreadTerminate | ThreadSuspendResume,
		all:     StandardAll | ThreadTerminate | ThreadSuspendResume | ThreadGetContext | ThreadSetContext,
	},
	ClassSection: {
		read:    ReadControl | SectionMapRead | SectionQuery,
		write:   ReadControl | SectionMapWrite | SectionExtendSize,
		execute: ReadControl | SectionMapExecute,
		all:     StandardAll | SectionQuery | SectionMapWrite | SectionMapRead | SectionMapExecute | SectionExtendSize,
	},
}

// classCap 是每个类别允许持有的具体权位上限（generic 位永远不在上限内）。
var classCap = map[Class]Mask{
	ClassFile: StandardAll | FileReadData | FileWriteData | FileAppendData |
		FileExecute | FileReadAttributes | FileWriteAttributes,
	ClassEvent:   StandardAll | EventQueryState | EventModifyState,
	ClassProcess: StandardAll | ProcessTerminate | ProcessVMRead | ProcessVMWrite | ProcessDupHandle | ProcessQueryInformation,
	ClassThread:  StandardAll | ThreadTerminate | ThreadSuspendResume | ThreadGetContext | ThreadSetContext,
	ClassSection: StandardAll | SectionQuery | SectionMapWrite | SectionMapRead | SectionMapExecute | SectionExtendSize,
}

// CapFor 返回对象类别的权限上限；未知类别返回 0。
func CapFor(c Class) Mask {
	return classCap[c]
}

// MapGeneric 按类别把 generic 位展开为具体权位，非 generic 位原样保留。
// 多个 generic 位同时出现时按并集展开，与 Windows MapGenericMask 的语义一致。
func MapGeneric(c Class, m Mask) Mask {
	mp, ok := mappings[c]
	if !ok {
		return m &^ genericBits
	}
	out := m &^ genericBits
	if m&GenericRead != 0 {
		out |= mp.read
	}
	if m&GenericWrite != 0 {
		out |= mp.write
	}
	if m&GenericExecute != 0 {
		out |= mp.execute
	}
	if m&GenericAll != 0 {
		out |= mp.all
	}
	return out
}

// Apply 是“申请掩码 -> 类别裁剪后实际授权”的唯一入口：
// 先展开 generic，再与该类别的上限取交集。
func Apply(c Class, requested Mask) Mask {
	return MapGeneric(c, requested) & CapFor(c)
}

// IsSubset 判断 sub 的所有置位是否都包含在 super 中。
func IsSubset(sub, super Mask) bool {
	return sub&^super == 0
}

// bitName 记录单个权位的名称，供 String 使用。
type bitName struct {
	bit  Mask
	name string
}

var namedBits = []bitName{
	{GenericRead, "GENERIC_READ"},
	{GenericWrite, "GENERIC_WRITE"},
	{GenericExecute, "GENERIC_EXECUTE"},
	{GenericAll, "GENERIC_ALL"},
	{Delete, "DELETE"},
	{ReadControl, "READ_CONTROL"},
	{WriteDAC, "WRITE_DAC"},
	{WriteOwner, "WRITE_OWNER"},
	{Synchronize, "SYNCHRONIZE"},
	{FileReadData, "FILE_READ_DATA"},
	{FileWriteData, "FILE_WRITE_DATA"},
	{FileAppendData, "FILE_APPEND_DATA"},
	{FileExecute, "FILE_EXECUTE"},
	{FileReadAttributes, "FILE_READ_ATTRIBUTES"},
	{FileWriteAttributes, "FILE_WRITE_ATTRIBUTES"},
	{EventQueryState, "EVENT_QUERY_STATE"},
	{EventModifyState, "EVENT_MODIFY_STATE"},
	{ProcessTerminate, "PROCESS_TERMINATE"},
	{ProcessVMRead, "PROCESS_VM_READ"},
	{ProcessVMWrite, "PROCESS_VM_WRITE"},
	{ProcessDupHandle, "PROCESS_DUP_HANDLE"},
	{ProcessQueryInformation, "PROCESS_QUERY_INFORMATION"},
	{ThreadTerminate, "THREAD_TERMINATE"},
	{ThreadSuspendResume, "THREAD_SUSPEND_RESUME"},
	{ThreadGetContext, "THREAD_GET_CONTEXT"},
	{ThreadSetContext, "THREAD_SET_CONTEXT"},
	{SectionQuery, "SECTION_QUERY"},
	{SectionMapWrite, "SECTION_MAP_WRITE"},
	{SectionMapRead, "SECTION_MAP_READ"},
	{SectionMapExecute, "SECTION_MAP_EXECUTE"},
	{SectionExtendSize, "SECTION_EXTEND_SIZE"},
}

// String 输出权位名称的并集；未命名位以 0x 十六进制补足。
func (m Mask) String() string {
	if m == 0 {
		return "0"
	}
	var names []string
	rest := m
	for _, nb := range namedBits {
		if m&nb.bit == nb.bit {
			names = append(names, nb.name)
			rest &^= nb.bit
		}
	}
	if rest != 0 {
		names = append(names, "0x"+strings.ToUpper(hex4(uint32(rest))))
	}
	return strings.Join(names, "|")
}

// hex4 返回至少 1 位的十六进制字符串。
func hex4(v uint32) string {
	const digits = "0123456789ABCDEF"
	buf := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		buf[i] = digits[v&0xF]
		v >>= 4
	}
	i := 0
	for i < 7 && buf[i] == '0' {
		i++
	}
	return string(buf[i:])
}
