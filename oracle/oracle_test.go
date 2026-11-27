package oracle_test

import (
	"testing"

	"example.invalid/local-fixture/classifier"
	"example.invalid/local-fixture/fixture"
	"example.invalid/local-fixture/model"
	"example.invalid/local-fixture/oracle"
)

// 差分测试：独立朴素全枚举 oracle 必须与 classifier 的三分类、
// 违规/安全顺序数、最短证据长度完全一致。
func TestOracleAgreesWithClassifier(t *testing.T) {
	small := []*model.Scenario{
		fixture.PartialOrderCounterexample(),
		fixture.PartialOrderAlwaysSafe(),
		fixture.PartialOrderAlwaysViolation(),
		fixture.PrivilegeEscalation(),
		fixture.GenericMaskNarrow(),
		fixture.NonInheritableAlias(),
	}
	for _, sc := range small {
		t.Run(sc.Name, func(t *testing.T) {
			rep, err := oracle.Enumerate(sc, 0)
			if err != nil {
				t.Fatalf("oracle 枚举失败: %v", err)
			}
			verdict, err := classifier.Classify(sc)
			if err != nil {
				t.Fatalf("classifier 失败: %v", err)
			}
			if rep.Linearizations != verdict.Linearizations {
				t.Fatalf("线性化数不一致: oracle=%d classifier=%d",
					rep.Linearizations, verdict.Linearizations)
			}
			if rep.EscalationCount != verdict.EscalationOrders ||
				rep.SafeCount != verdict.SafeOrders {
				t.Fatalf("违规/安全顺序数不一致: oracle(v=%d,s=%d) classifier(v=%d,s=%d)",
					rep.EscalationCount, rep.SafeCount,
					verdict.EscalationOrders, verdict.SafeOrders)
			}
			if rep.Outcome() != int(verdict.Outcome) {
				t.Fatalf("三分类不一致: oracle=%d classifier=%d", rep.Outcome(), verdict.Outcome)
			}
			// classifier 的违规证据是最短违规前缀，长度不应超过 oracle 的
			// 最短完整违规顺序长度。
			ov := rep.ShortestViolation()
			if verdict.Violation != nil && ov != nil &&
				len(verdict.Violation.Order) > len(ov) {
				t.Fatalf("最短违规证据比 oracle 最短违规顺序还长: %d > %d",
					len(verdict.Violation.Order), len(ov))
			}
			sf := rep.ShortestSafe()
			if verdict.Safe != nil && sf != nil &&
				len(verdict.Safe.Order) != len(sf) {
				t.Fatalf("最短安全顺序长度不一致: classifier=%d oracle=%d",
					len(verdict.Safe.Order), len(sf))
			}
		})
	}
}

// 全枚举对每条线性化都应给出可重放结果，且顺序数与事件数自洽。
func TestEnumerateCoversAllOrders(t *testing.T) {
	sc := fixture.PartialOrderCounterexample()
	rep, err := oracle.Enumerate(sc, 0)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Linearizations < 2 {
		t.Fatalf("反例夹具至少有 2 条合法顺序，实际=%d", rep.Linearizations)
	}
	for _, o := range rep.Orders {
		if len(o.Order) != len(sc.Events) {
			t.Fatalf("每条全序长度应等于事件数 %d", len(sc.Events))
		}
	}
}
