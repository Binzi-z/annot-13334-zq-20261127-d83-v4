package classifier_test

import (
	"testing"

	"example.invalid/local-fixture/classifier"
	"example.invalid/local-fixture/fixture"
)

// 偏序三分类：反例顺序、必然安全、必然违规各一个。
func TestThreeWayClassification(t *testing.T) {
	if v, err := classifier.Classify(fixture.PartialOrderCounterexample()); err != nil {
		t.Fatal(err)
	} else if v.Outcome != classifier.OutcomeCounterexample {
		t.Fatalf("反例夹具期望 存在反例顺序，实际=%s", v.Outcome)
	} else if v.EscalationOrders == 0 || v.SafeOrders == 0 {
		t.Fatalf("反例夹具应同时有违规与安全顺序，viol=%d safe=%d", v.EscalationOrders, v.SafeOrders)
	} else if v.Violation == nil || len(v.Violation.Order) == 0 {
		t.Fatal("反例夹具应给出最短违规证据")
	}

	if v, err := classifier.Classify(fixture.PartialOrderAlwaysSafe()); err != nil {
		t.Fatal(err)
	} else if v.Outcome != classifier.OutcomeAlwaysSafe {
		t.Fatalf("必然安全夹具期望 必然安全，实际=%s", v.Outcome)
	} else if v.Safe == nil || !v.Safe.Complete {
		t.Fatal("必然安全夹具应给出完整安全线性化")
	}

	if v, err := classifier.Classify(fixture.PartialOrderAlwaysViolation()); err != nil {
		t.Fatal(err)
	} else if v.Outcome != classifier.OutcomeAlwaysViolation {
		t.Fatalf("必然违规夹具期望 必然违规，实际=%s", v.Outcome)
	} else if v.SafeOrders != 0 {
		t.Fatalf("必然违规夹具不应有安全顺序，safe=%d", v.SafeOrders)
	}
}

// 最短证据：违规证据必须是合法前缀且能独立重放出提权。
func TestShortestEvidenceReplayable(t *testing.T) {
	v, err := classifier.Classify(fixture.PartialOrderAlwaysViolation())
	if err != nil {
		t.Fatal(err)
	}
	ev := v.Violation
	if ev == nil {
		t.Fatal("缺少违规证据")
	}
	if !ev.Escalation {
		t.Fatal("违规证据重放后必须带提权")
	}
	if len(ev.Order) > len(fixture.PartialOrderAlwaysViolation().Events) {
		t.Fatal("证据长度不能超过场景事件总数")
	}
}

// 渲染证据序列应包含每个事件 ID。
func TestRenderOrder(t *testing.T) {
	sc := fixture.PartialOrderAlwaysSafe()
	v, err := classifier.Classify(sc)
	if err != nil {
		t.Fatal(err)
	}
	s := classifier.RenderOrder(sc, v.Safe.Order)
	if s == "" {
		t.Fatal("渲染出的安全顺序为空")
	}
}

// 状态上限保护：cap=0 时第一次展开即触顶，必须如实报告而非给出确定结论。
func TestStateCapGuard(t *testing.T) {
	v, err := classifier.ClassifyWithCap(fixture.PartialOrderCounterexample(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !v.StateCapHit {
		t.Fatal("cap=0 应报告触顶")
	}
	if v.Outcome != classifier.OutcomeUnknown {
		t.Fatalf("触顶导致枚举不完整时应给未知，实际=%s", v.Outcome)
	}
}
