// handlecheck 是离线句柄权限检查器的命令行演示。
//
// 它只消费内存里的合成对象/掩码/事件，不打开任何真实系统句柄，
// 且仅依赖 Go 标准库。默认跑全部教学夹具并打印三分类与最短证据；
// -scale 跑跨多个不相干进程组的规模检查，报告重算组与活动对象峰值。
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"

	"example.invalid/local-fixture/analyzer"
	"example.invalid/local-fixture/classifier"
	"example.invalid/local-fixture/engine"
	"example.invalid/local-fixture/fixture"
	"example.invalid/local-fixture/model"
)

func main() {
	scaleGroups := flag.Int("scale", 0, "规模检查：不相干进程组数量（0=只跑夹具）")
	procsPerGroup := flag.Int("procs", 4, "规模检查：每组进程数")
	handlesPerProc := flag.Int("handles", 3, "规模检查：每进程句柄数")
	flag.Parse()

	if *scaleGroups > 0 {
		runScale(*scaleGroups, *procsPerGroup, *handlesPerProc)
		return
	}
	runFixtures()
}

func runFixtures() {
	fmt.Println("== 单条合法全序重放（确定性检查器）==")
	for _, sc := range fixture.All() {
		if err := sc.Validate(); err != nil {
			fmt.Printf("场景 %-32s 非法: %v\n", sc.Name, err)
			continue
		}
		order := mustTopo(sc)
		rep := analyzer.Replay(sc, order)
		verdict, err := classifier.Classify(sc)
		if err != nil {
			fmt.Printf("场景 %-32s 分类失败: %v\n", sc.Name, err)
			continue
		}
		fmt.Printf("\n[场景] %s\n", sc.Name)
		fmt.Printf("  线性化数=%d  违规顺序=%d  安全顺序=%d  判定=%s\n",
			verdict.Linearizations, verdict.EscalationOrders, verdict.SafeOrders, verdict.Outcome)
		if rep.HasEscalation {
			fmt.Printf("  提权缺陷: %d 条\n", countEscalation(rep))
		}
		for _, d := range rep.Defects {
			fmt.Printf("    - %s\n", d)
		}
		if verdict.Violation != nil {
			fmt.Printf("  最短违规证据(长度=%d, 完整=%v): %s\n",
				len(verdict.Violation.Order), verdict.Violation.Complete,
				classifier.RenderOrder(sc, verdict.Violation.Order))
		}
		if verdict.Safe != nil {
			fmt.Printf("  最短安全顺序(长度=%d): %s\n",
				len(verdict.Safe.Order), classifier.RenderOrder(sc, verdict.Safe.Order))
		}
		if len(rep.Peak) > 0 {
			fmt.Printf("  活动对象峰值: %v\n", rep.Peak)
		}
	}
}

func runScale(groups, procsPerGroup, handlesPerProc int) {
	fmt.Printf("== 规模检查：%d 个不相干进程组，每组 %d 进程 / %d 句柄 ==\n",
		groups, procsPerGroup, handlesPerProc)
	sc := fixture.ScaleBuild(groups, procsPerGroup, handlesPerProc)
	batches := fixture.ScaleBatches(sc, groups)
	eng := engine.New(sc.Objects)
	for i, batch := range batches {
		rep, err := eng.IngestBatch(batch)
		if err != nil {
			fmt.Fprintf(os.Stderr, "第 %d 批失败: %v\n", i, err)
			os.Exit(1)
		}
		fmt.Printf("批次 %d: 重算组=%v  当前总组数=%d\n", i, rep.RecomputedGroups, rep.TotalGroups)
	}
	fmt.Println("\n每组保留的活动对象峰值：")
	for _, gr := range eng.AllResults() {
		fmt.Printf("  组 %d  进程=%v  重算次数=%d  组内峰值=%d  分对象峰值=%v\n",
			gr.GroupID, gr.Procs, gr.RecomputeCnt, gr.PeakLive, gr.PeakPerObject)
	}
}

func countEscalation(rep *analyzer.Report) int {
	n := 0
	for _, d := range rep.Defects {
		if d.Escalation {
			n++
		}
	}
	return n
}

// mustTopo 取一条确定性合法全序（Kahn，候选取最小 ID），错误即退出。
func mustTopo(sc *model.Scenario) []model.EventID {
	adj, _, err := sc.Precedence()
	if err != nil {
		fmt.Fprintf(os.Stderr, "偏序错误: %v\n", err)
		os.Exit(1)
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
			fmt.Fprintln(os.Stderr, "偏序存在环")
			os.Exit(1)
		}
		sort.Slice(ready, func(i, j int) bool { return ready[i] < ready[j] })
		pick := ready[0]
		order = append(order, pick)
		delete(alive, pick)
		for _, to := range adj[pick] {
			indeg[to]--
		}
	}
	return order
}
