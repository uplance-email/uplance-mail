package referral

import (
	"context"
	"time"

	"uplancemail/internal/app"
)

// Evaluate runs the worker's evaluation as of now.
func Evaluate(a *app.App, now time.Time) (Result, error) {
	v, _ := services.Load(a)
	return v.(*service).evaluate(context.Background(), now)
}
