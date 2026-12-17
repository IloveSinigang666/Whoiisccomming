package main

// Hour-of-day inbound-traffic baseline: an EWMA of kbit/s per hour slot,
// kept in Redis so it survives restarts and builds up over ~2 weeks (TTL).
// The flood engine uses it to answer "is this abnormal FOR THIS HOUR?" —
// a 2 AM batch job and a 2 PM video call have very different normals.
//
// Cold start is honest: until >= 3 observations exist for a slot the factor
// is suppressed (0), so no baseline evidence is ever shown from thin air.

import (
	"context"
	"fmt"
	"strconv"
	"time"
)

const (
	baselineKey     = "ns:base:in"
	baselineAlpha   = 0.15
	baselineMinN    = 3 // observations before the factor is used
	baselineTTL     = 14 * 24 * time.Hour
	baselineTimeout = 800 * time.Millisecond
)

// redisBaseline implements baselineStore on top of the shared redis client.
type redisBaseline struct {
	wr *writer
}

func newRedisBaseline(wr *writer) *redisBaseline {
	return &redisBaseline{wr: wr}
}

// get returns the stored EWMA (kbps) and observation count for an hour slot.
func (b *redisBaseline) get(slot int) (float64, int) {
	r := b.wr.Redis()
	if r == nil {
		return 0, 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), baselineTimeout)
	defer cancel()
	vals, err := r.HMGet(ctx, baselineKey,
		fmt.Sprintf("e%d", slot), fmt.Sprintf("n%d", slot)).Result()
	if err != nil || len(vals) < 2 {
		return 0, 0
	}
	e, _ := strconv.ParseFloat(fmt.Sprint(vals[0]), 64)
	n, _ := strconv.Atoi(fmt.Sprint(vals[1]))
	return e, n
}

// baselineFold is the pure EWMA step: fold `cur` into the existing (e, n)
// estimate and return the updated estimate plus the deviation factor
// (0 = suppressed: cold start or the estimate is below the noise floor).
func baselineFold(e float64, n int, cur float64) (float64, int, float64) {
	if n == 0 || e <= 0 {
		e = cur
	} else {
		e = baselineAlpha*cur + (1-baselineAlpha)*e
	}
	n++
	if n < baselineMinN || e < 200 { // floor: don't ratio against noise
		return e, n, 0
	}
	return e, n, cur / e
}

// Update folds the current window's inbound rate into the hour slot's EWMA
// and returns the deviation factor (cur / ewma). 0 = suppressed (cold start
// or no redis). Never blocks the detector: tiny timeout, errors are silent.
func (b *redisBaseline) Update(hourOfDay int, curKbps float64) float64 {
	r := b.wr.Redis()
	if r == nil || curKbps < 0 {
		return 0
	}
	e, n := b.get(hourOfDay)
	e, n, factor := baselineFold(e, n, curKbps)

	ctx, cancel := context.WithTimeout(context.Background(), baselineTimeout)
	defer cancel()
	key := baselineKey
	if err := r.HSet(ctx, key,
		fmt.Sprintf("e%d", hourOfDay), e,
		fmt.Sprintf("n%d", hourOfDay), n).Err(); err != nil {
		return 0
	}
	_ = r.Expire(ctx, key, baselineTTL).Err()
	return factor
}
