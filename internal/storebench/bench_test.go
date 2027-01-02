package storebench

import "testing"

func TestSamplingCoversMixedWorkload(t *testing.T) {
	stride, indices := sampleIndices(600000)
	var writes int
	for n, i := range indices {
		if i/stride != n || i >= 600000 {
			t.Fatal(i)
		}
		if i%10 == 0 {
			writes++
		}
	}
	if writes < 5500 || writes > 6500 {
		t.Fatal("biased mixed sample", writes)
	}
}
