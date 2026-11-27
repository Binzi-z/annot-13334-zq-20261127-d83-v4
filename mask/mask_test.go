package mask_test

import (
	"testing"

	"example.invalid/local-fixture/mask"
)

func TestApplyCapsToClass(t *testing.T) {
	// section 类别上限不含 event 权位：申请里混入的 event 位必须被裁掉。
	got := mask.Apply(mask.ClassSection, mask.SectionMapRead|mask.EventModifyState)
	if got&mask.EventModifyState != 0 {
		t.Fatalf("section 上限不应含 event 位，got=%s", got)
	}
	if got&mask.SectionMapRead == 0 {
		t.Fatalf("section 读位应保留，got=%s", got)
	}
}

func TestGenericMappingExpandsThenCaps(t *testing.T) {
	// GENERIC_READ on file 应展开为具体文件读权位，且不含 generic 位。
	got := mask.Apply(mask.ClassFile, mask.GenericRead)
	if got&mask.GenericRead != 0 {
		t.Fatalf("generic 位不应残留，got=%s", got)
	}
	if got&mask.FileReadData == 0 {
		t.Fatalf("GENERIC_READ 应展开出 FILE_READ_DATA，got=%s", got)
	}
	if got&mask.FileWriteData != 0 {
		t.Fatalf("GENERIC_READ 不应含 FILE_WRITE_DATA，got=%s", got)
	}
}

func TestGenericAllIsBoundedByCap(t *testing.T) {
	got := mask.Apply(mask.ClassEvent, mask.GenericAll)
	cap := mask.CapFor(mask.ClassEvent)
	if !mask.IsSubset(got, cap) {
		t.Fatalf("GENERIC_ALL 展开后必须仍在类别上限内，got=%s cap=%s", got, cap)
	}
	if got&mask.EventQueryState == 0 || got&mask.EventModifyState == 0 {
		t.Fatalf("event GENERIC_ALL 应含两个 event 具体位，got=%s", got)
	}
}

func TestIsSubset(t *testing.T) {
	if !mask.IsSubset(mask.FileReadData, mask.FileReadData|mask.FileWriteData) {
		t.Fatal("读应是读写并集的子集")
	}
	if mask.IsSubset(mask.FileReadData|mask.FileWriteData, mask.FileReadData) {
		t.Fatal("读写并集不是读的子集")
	}
}

func TestStringRoundTrip(t *testing.T) {
	m := mask.FileReadData | mask.Delete
	s := m.String()
	if s == "" || s == "0" {
		t.Fatalf("命名位字符串异常: %q", s)
	}
}

// 覆盖全部类别的 generic 展开：结果必须落在各自类别上限内，
// 且不残留任何 generic 位。
func TestGenericMappingForEveryClass(t *testing.T) {
	classes := []mask.Class{
		mask.ClassFile, mask.ClassEvent, mask.ClassProcess,
		mask.ClassThread, mask.ClassSection,
	}
	generics := []mask.Mask{mask.GenericRead, mask.GenericWrite, mask.GenericExecute, mask.GenericAll}
	for _, c := range classes {
		cap := mask.CapFor(c)
		if cap == 0 {
			t.Fatalf("类别 %s 上限不应为 0", c)
		}
		for _, g := range generics {
			got := mask.Apply(c, g)
			if got&(mask.GenericAll|mask.GenericExecute|mask.GenericWrite|mask.GenericRead) != 0 {
				t.Fatalf("%s 应用 %s 后残留 generic 位: %s", c, g, got)
			}
			if !mask.IsSubset(got, cap) {
				t.Fatalf("%s 的 %s 展开 %s 超出上限 %s", c, g, got, cap)
			}
			if got == 0 {
				t.Fatalf("%s 的 %s 展开不应为空", c, g)
			}
		}
	}
}

// 未知类别：generic 位被剥离，Apply 返回 0。
func TestUnknownClass(t *testing.T) {
	if got := mask.Apply(mask.ClassUnknown, mask.GenericAll|mask.FileReadData); got != 0 {
		t.Fatalf("未知类别应裁掉所有位，got=%s", got)
	}
	if got := mask.CapFor(mask.ClassUnknown); got != 0 {
		t.Fatalf("未知类别上限应为 0，got=%s", got)
	}
	if s := mask.Class(99).String(); s != "unknown" {
		t.Fatalf("未知类别字符串错误: %s", s)
	}
}

// 字符串：零值、纯未命名位、命名与未命名混合三种分支。
func TestStringBranches(t *testing.T) {
	if (mask.Mask(0)).String() != "0" {
		t.Fatal("零掩码应渲染为 0")
	}
	// bit27 在所有命名常量之外，应走 0x 十六进制分支。
	unnamed := mask.Mask(0x08000000)
	if s := unnamed.String(); len(s) < 3 || s[:2] != "0x" {
		t.Fatalf("未命名位应带 0x 前缀，got=%q", s)
	}
	// 命名位 + 未命名位混合。
	mix := mask.FileReadData | unnamed
	s := mix.String()
	if s == "" || s == "0" {
		t.Fatalf("混合位字符串异常: %q", s)
	}
}
