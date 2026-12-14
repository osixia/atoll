package islets

import (
	"context"

	"github.com/osixia/atoll/contracts/diskimage"
)

const maxPortableCapacity = diskimage.MaxPortableCapacity

func InspectPortableLayer(ctx context.Context, input string, capacity int64) error {
	_, err := inspectPortableLayer(ctx, input, capacity, capacity)
	return err
}

func inspectPortableLayer(ctx context.Context, input string, minCapacity, maxCapacity int64) (int64, error) {
	return (diskimage.Tools{}).InspectLayer(ctx, input, minCapacity, maxCapacity)
}

func rebasePortable(ctx context.Context, input, parent string, capacity int64) (int64, error) {
	return (diskimage.Tools{}).Rebase(ctx, input, parent, capacity)
}

func convertPortable(ctx context.Context, input, output, base string, parents []string, capacity int64) error {
	return (diskimage.Tools{}).Convert(ctx, input, output, base, parents, capacity)
}
