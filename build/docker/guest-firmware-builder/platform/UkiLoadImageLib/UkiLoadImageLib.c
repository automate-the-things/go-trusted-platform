/** @file
  Starts the one image this firmware may start: the measured, signed kernel.

  This is the QemuLoadImageLib of the guest firmware. The two instances edk2
  ships do not fit it:

  - both start a blob named "shim" before the kernel. QemuKernelLoaderFsDxe
    checks the hashes of the kernel, the initial ramdisk and the command line
    only, so the host could start any image the Secure Boot keys accept, an old
    one for example, under the launch measurement of another;
  - both hand the host's initial ramdisk and command line to the image;
  - both return on a failure, and the boot manager then looks for a default boot
    file in every file system, the host's kernel file system included.

  Here nothing but the kernel is started, it gets no load options, and a
  failure stops the machine.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>

#include <Guid/QemuKernelLoaderFsMedia.h>
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/QemuLoadImageLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Protocol/DevicePath.h>
#include <Protocol/LoadedImage.h>

#pragma pack (1)
typedef struct {
  EFI_DEVICE_PATH_PROTOCOL    FilePathHeader;
  CHAR16                      FilePath[sizeof (L"kernel") / sizeof (CHAR16)];
} KERNEL_FILE_DEVPATH;

typedef struct {
  VENDOR_DEVICE_PATH          VenMediaNode;
  KERNEL_FILE_DEVPATH         FileNode;
  EFI_DEVICE_PATH_PROTOCOL    EndNode;
} KERNEL_VENMEDIA_FILE_DEVPATH;
#pragma pack ()

STATIC CONST KERNEL_VENMEDIA_FILE_DEVPATH  mKernelDevicePath = {
  {
    {
      MEDIA_DEVICE_PATH, MEDIA_VENDOR_DP,
      { sizeof (VENDOR_DEVICE_PATH)       }
    },
    QEMU_KERNEL_LOADER_FS_MEDIA_GUID
  },  {
    {
      MEDIA_DEVICE_PATH, MEDIA_FILEPATH_DP,
      { sizeof (KERNEL_FILE_DEVPATH)      }
    },
    L"kernel",
  },  {
    END_DEVICE_PATH_TYPE, END_ENTIRE_DEVICE_PATH_SUBTYPE,
    { sizeof (EFI_DEVICE_PATH_PROTOCOL) }
  }
};

/**
  Say why nothing runs, and stop the machine.

  @param[in] Step    What did not succeed.
  @param[in] Status  The status it returned.
**/
STATIC
VOID
Stop (
  IN CONST CHAR8  *Step,
  IN EFI_STATUS   Status
  )
{
  AsciiPrint ("Guest firmware: stopped, %a: %r\n", Step, Status);
  DEBUG ((DEBUG_ERROR, "Guest firmware: stopped, %a: %r\n", Step, Status));
  CpuDeadLoop ();
}

/**
  Load the kernel, whose hash QemuKernelLoaderFsDxe has checked against the
  measured page. LoadImage () checks its signature against the built-in keys.

  @param[out] ImageHandle  The handle of the loaded image.

  @retval EFI_SUCCESS  The image was loaded. There is no other return.
**/
EFI_STATUS
EFIAPI
QemuLoadKernelImage (
  OUT EFI_HANDLE  *ImageHandle
  )
{
  EFI_STATUS                 Status;
  EFI_HANDLE                 KernelHandle;
  EFI_LOADED_IMAGE_PROTOCOL  *LoadedImage;

  KernelHandle = NULL;
  Status       = gBS->LoadImage (
                        FALSE,        // BootPolicy: exact match required
                        gImageHandle, // ParentImageHandle
                        (EFI_DEVICE_PATH_PROTOCOL *)&mKernelDevicePath,
                        NULL,         // SourceBuffer
                        0,            // SourceSize
                        &KernelHandle
                        );
  if (EFI_ERROR (Status)) {
    //
    // EFI_NOT_FOUND: no kernel, or no hash page to check it with.
    // EFI_ACCESS_DENIED, EFI_SECURITY_VIOLATION: no accepted signature.
    //
    Stop ("no verified image", Status);
  }

  Status = gBS->HandleProtocol (
                  KernelHandle,
                  &gEfiLoadedImageProtocolGuid,
                  (VOID **)&LoadedImage
                  );
  if (EFI_ERROR (Status)) {
    Stop ("the loaded image has no image protocol", Status);
  }

  LoadedImage->LoadOptions     = NULL;
  LoadedImage->LoadOptionsSize = 0;

  *ImageHandle = KernelHandle;
  return EFI_SUCCESS;
}

/**
  Start the image. An image that ends leaves nothing else to run.

  @param[in,out] ImageHandle  The handle QemuLoadKernelImage () returned.

  @return  Does not return.
**/
EFI_STATUS
EFIAPI
QemuStartKernelImage (
  IN  OUT EFI_HANDLE  *ImageHandle
  )
{
  EFI_STATUS  Status;

  Status = gBS->StartImage (*ImageHandle, NULL, NULL);
  Stop ("the image ended", Status);
  return Status;
}

/**
  Unload an image QemuLoadKernelImage () loaded.

  @param[in] ImageHandle  The handle of the image.

  @return  The status of UnloadImage ().
**/
EFI_STATUS
EFIAPI
QemuUnloadKernelImage (
  IN  EFI_HANDLE  ImageHandle
  )
{
  return gBS->UnloadImage (ImageHandle);
}
