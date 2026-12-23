package test

import (
	"errors"
	"testing"

	"github.com/WeiqiNs/GoPFE/group"
)

func (s innerProduct[M, K, P, C]) schemeName() string { return s.name }

func TestInnerProduct(t *testing.T) {
	for _, s := range innerProductSchemes {
		t.Run(s.schemeName(), s.test)
	}
}

func (s innerProduct[M, K, P, C]) test(t *testing.T) {
	t.Run("DecryptsInnerProductsExactlyWithinTheRange", func(t *testing.T) {
		msk := must(s.setup(4))
		decrypt, decryptPrepared := s.decryptors(msk, -100, 100)
		sk := must(s.keyGen(msk, []int64{1, -2, 3, 4}))
		prepared := s.prepare(sk)
		cases := []struct {
			x    []int64
			want int64
			ok   bool
		}{
			{[]int64{5, 6, 7, 8}, 46, true},
			{[]int64{-4, 5, -6, 0}, -32, true},
			{[]int64{2, 1, 0, 0}, 0, true},
			{[]int64{0, 0, 0, 25}, 100, true},
			{[]int64{0, 0, 0, -25}, -100, true},
			{[]int64{1, 0, 0, 25}, 0, false},
			{[]int64{-1, 0, 0, -25}, 0, false},
		}
		for _, c := range cases {
			ct := must(s.encrypt(msk, c.x))
			if got, ok := decrypt(sk, ct); got != c.want || ok != c.ok {
				t.Errorf("x = %v: got (%d, %v), want (%d, %v)", c.x, got, ok, c.want, c.ok)
			}
			if got, ok := decryptPrepared(prepared, ct); got != c.want || ok != c.ok {
				t.Errorf("x = %v with a prepared key: got (%d, %v), want (%d, %v)", c.x, got, ok, c.want, c.ok)
			}
		}
	})

	t.Run("DecryptsOneCiphertextUnderManyKeys", func(t *testing.T) {
		msk := must(s.setup(4))
		decrypt, _ := s.decryptors(msk, -100, 100)
		ct := must(s.encrypt(msk, []int64{5, 6, 7, 8}))
		cases := []struct {
			y    []int64
			want int64
		}{
			{[]int64{1, -2, 3, 4}, 46},
			{[]int64{0, 0, 0, 1}, 8},
			{[]int64{1, 1, 1, 1}, 26},
		}
		for _, c := range cases {
			if got, ok := decrypt(must(s.keyGen(msk, c.y)), ct); got != c.want || !ok {
				t.Errorf("y = %v: got (%d, %v), want (%d, true)", c.y, got, ok, c.want)
			}
		}
	})

	t.Run("RejectsDimensionsBelowTheMinimum", func(t *testing.T) {
		for n := range max(1, s.minN) {
			if _, err := s.setup(n); !errors.Is(err, group.ErrShape) {
				t.Errorf("setup(%d): got %v, want ErrShape", n, err)
			}
		}
		var zero M
		if _, err := s.keyGen(zero, nil); !errors.Is(err, group.ErrShape) {
			t.Errorf("keyGen(zero-value key): got %v, want ErrShape", err)
		}
		if _, err := s.encrypt(zero, nil); !errors.Is(err, group.ErrShape) {
			t.Errorf("encrypt(zero-value key): got %v, want ErrShape", err)
		}
	})

	t.Run("RejectsVectorsOfTheWrongLength", func(t *testing.T) {
		msk := must(s.setup(4))
		for _, v := range [][]int64{{1, 2, 3}, {1, 2, 3, 4, 5}} {
			if _, err := s.keyGen(msk, v); !errors.Is(err, group.ErrShape) {
				t.Errorf("keyGen(%v): got %v, want ErrShape", v, err)
			}
			if _, err := s.encrypt(msk, v); !errors.Is(err, group.ErrShape) {
				t.Errorf("encrypt(%v): got %v, want ErrShape", v, err)
			}
		}
	})

	t.Run("EncodingsRoundTripAndDecrypt", func(t *testing.T) {
		msk := must(s.setup(4))
		restored := roundTrip(t, msk)
		sk := roundTrip(t, must(s.keyGen(restored, []int64{1, -2, 3, 4})))
		ct := roundTrip(t, must(s.encrypt(msk, []int64{5, 6, 7, 8})))
		decrypt, _ := s.decryptors(restored, -100, 100)
		if got, ok := decrypt(sk, ct); got != 46 || !ok {
			t.Errorf("got (%d, %v), want (46, true)", got, ok)
		}
		rejectsTruncated(t, msk)
		rejectsTruncated(t, sk)
		rejectsTruncated(t, ct)

		n := max(1, s.minN)
		function, message := make([]int64, n), make([]int64, n)
		function[0], message[0] = -3, 7
		msk = must(s.setup(n))
		restored = roundTrip(t, msk)
		sk = roundTrip(t, must(s.keyGen(restored, function)))
		ct = roundTrip(t, must(s.encrypt(msk, message)))
		decrypt, _ = s.decryptors(restored, -100, 100)
		if got, ok := decrypt(sk, ct); got != -21 || !ok {
			t.Errorf("n = %d: got (%d, %v), want (-21, true)", n, got, ok)
		}
	})

	t.Run("ThreadsShareOneKeyAndTable", func(t *testing.T) {
		msk := must(s.setup(4))
		decrypt, decryptPrepared := s.decryptors(msk, -100, 100)
		sk := must(s.keyGen(msk, []int64{1, -2, 3, 4}))
		prepared := s.prepare(sk)
		var cts []C
		var want []int64
		for k := range int64(8) {
			cts = append(cts, must(s.encrypt(msk, []int64{k, 1, -k, 2})))
			want = append(want, 6-2*k)
		}
		decryptConcurrently(t, decrypt, sk, cts, want)
		decryptConcurrently(t, decryptPrepared, prepared, cts, want)
	})
}
