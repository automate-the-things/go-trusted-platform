//go:build azurecompute

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package azure

import (
	"context"
	"net/http"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	armcompute "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
)

// latestVersion names the newest version of a marketplace image.
const latestVersion = "latest"

// imageClients read the three kinds of image a VM is made from. An image ID
// may name another subscription than the VM's.
type imageClients struct {
	subscriptionID string
	cred           azcore.TokenCredential
	opts           *arm.ClientOptions
	marketplace    *armcompute.VirtualMachineImagesClient
}

func newImageClients(subscriptionID string, cred azcore.TokenCredential, opts *arm.ClientOptions) (imageClients, error) {
	marketplace, err := armcompute.NewVirtualMachineImagesClient(subscriptionID, cred, opts)
	return imageClients{subscriptionID: subscriptionID, cred: cred, opts: opts, marketplace: marketplace}, err
}

// ListSKUs implements vmAPI.
func (c *armClients) ListSKUs(ctx context.Context, location string) ([]*armcompute.ResourceSKU, error) {
	pager := c.skus.NewListPager(&armcompute.ResourceSKUsClientListOptions{Filter: to.Ptr("location eq '" + location + "'")})
	var out []*armcompute.ResourceSKU
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, page.Value...)
	}
	return out, nil
}

// ImageDisks implements vmAPI.
func (c *armClients) ImageDisks(ctx context.Context, location string, image *armcompute.ImageReference) (imageDisks, error) {
	if image.ID == nil {
		return c.images.marketplaceDisks(ctx, location, image)
	}
	return c.images.disksOfID(ctx, *image.ID)
}

// marketplaceDisks reads the sizes from the answer itself: the SDK's type leaves
// them out.
func (c imageClients) marketplaceDisks(ctx context.Context, location string, image *armcompute.ImageReference) (imageDisks, error) {
	publisher, offer, sku, version := derefStr(image.Publisher), derefStr(image.Offer), derefStr(image.SKU), derefStr(image.Version)
	if strings.EqualFold(version, latestVersion) {
		newest, err := c.marketplace.List(ctx, location, publisher, offer, sku, &armcompute.VirtualMachineImagesClientListOptions{
			Orderby: to.Ptr("name desc"), Top: to.Ptr(int32(1)),
		})
		if err != nil {
			return imageDisks{}, err
		}
		if len(newest.VirtualMachineImageResourceArray) == 0 || newest.VirtualMachineImageResourceArray[0] == nil {
			return imageDisks{}, errSizeNotReported
		}
		version = derefStr(newest.VirtualMachineImageResourceArray[0].Name)
	}
	var answer *http.Response
	if _, err := c.marketplace.Get(runtime.WithCaptureResponse(ctx, &answer), location, publisher, offer, sku, version, nil); err != nil {
		return imageDisks{}, err
	}
	var body struct {
		Properties struct {
			OSDiskImage struct {
				SizeInGB int32 `json:"sizeInGb"`
			} `json:"osDiskImage"`
			DataDiskImages []struct {
				Lun      int32 `json:"lun"`
				SizeInGB int32 `json:"sizeInGb"`
			} `json:"dataDiskImages"`
		} `json:"properties"`
	}
	if err := runtime.UnmarshalAsJSON(answer, &body); err != nil {
		return imageDisks{}, err
	}
	disks := imageDisks{osGB: body.Properties.OSDiskImage.SizeInGB, dataGB: map[int32]int32{}}
	for _, disk := range body.Properties.DataDiskImages {
		disks.dataGB[disk.Lun] = disk.SizeInGB
	}
	return disks, nil
}

// disksOfID reads a managed image or a version of a gallery image. An ID without
// a version names the newest one, which cannot be told from here, so its size is
// not reported.
func (c imageClients) disksOfID(ctx context.Context, imageID string) (imageDisks, error) {
	id, err := arm.ParseResourceID(imageID)
	if err != nil {
		return imageDisks{}, err
	}
	subscription := id.SubscriptionID
	if subscription == "" {
		subscription = c.subscriptionID
	}
	disks := imageDisks{dataGB: map[int32]int32{}}
	switch strings.ToLower(id.ResourceType.String()) {
	case "microsoft.compute/images":
		client, err := armcompute.NewImagesClient(subscription, c.cred, c.opts)
		if err != nil {
			return imageDisks{}, err
		}
		image, err := client.Get(ctx, id.ResourceGroupName, id.Name, nil)
		if err != nil {
			return imageDisks{}, err
		}
		if image.Properties == nil || image.Properties.StorageProfile == nil || image.Properties.StorageProfile.OSDisk == nil {
			return imageDisks{}, errSizeNotReported
		}
		disks.osGB = derefInt32(image.Properties.StorageProfile.OSDisk.DiskSizeGB)
		for _, disk := range image.Properties.StorageProfile.DataDisks {
			disks.dataGB[derefInt32(disk.Lun)] = derefInt32(disk.DiskSizeGB)
		}
	case "microsoft.compute/galleries/images/versions":
		client, err := armcompute.NewGalleryImageVersionsClient(subscription, c.cred, c.opts)
		if err != nil {
			return imageDisks{}, err
		}
		image, err := client.Get(ctx, id.ResourceGroupName, id.Parent.Parent.Name, id.Parent.Name, id.Name, nil)
		if err != nil {
			return imageDisks{}, err
		}
		if image.Properties == nil || image.Properties.StorageProfile == nil || image.Properties.StorageProfile.OSDiskImage == nil {
			return imageDisks{}, errSizeNotReported
		}
		disks.osGB = derefInt32(image.Properties.StorageProfile.OSDiskImage.SizeInGB)
		for _, disk := range image.Properties.StorageProfile.DataDiskImages {
			disks.dataGB[derefInt32(disk.Lun)] = derefInt32(disk.SizeInGB)
		}
	default:
		return imageDisks{}, errSizeNotReported
	}
	return disks, nil
}

// derefInt32 safely dereferences a *int32, returning 0 for nil.
func derefInt32(n *int32) int32 {
	if n == nil {
		return 0
	}
	return *n
}
