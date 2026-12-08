'use client';

/**
 * vTPM bundle import (#2071): uploads an archive exported by
 * GET /api/v1/vtpm/bundles/{id}/export through VTPMService.importBundle
 * (POST /api/v1/vtpm/bundles/import, raw tar.gz body). The dialog never
 * calls fetch; a refusal shows the server's message.
 */

import { useState } from 'react';
import type { ImportBundleResponse } from 'trusted-platform-sdk';
import { Upload } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useVTPM } from '@/hooks';

export interface VTPMImportDialogProps {
  onImported: (bundle: ImportBundleResponse['bundle']) => void;
  /** Set by Gated on the trigger. */
  disabled?: boolean;
  /** Set by Gated on the trigger. */
  title?: string;
}

export function VTPMImportDialog({ onImported, disabled, title, ...gate }: VTPMImportDialogProps) {
  const vtpm = useVTPM();
  const [open, setOpen] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reset = () => {
    setFile(null);
    setBusy(false);
    setError(null);
  };

  const handleOpenChange = (next: boolean) => {
    setOpen(next);
    if (!next) reset();
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file || busy) return;
    setBusy(true);
    setError(null);
    try {
      const res = await vtpm.importBundle(file);
      // The REST handler answers with the flat BundleResponse ({id, ...}),
      // not the SDK's declared {bundle} (#445, as the detail page reads
      // getBundle): take the ID from either shape.
      const wire = res as unknown as { id?: string; bundle?: ImportBundleResponse['bundle'] };
      const bundle = wire.bundle ?? (wire as unknown as ImportBundleResponse['bundle']);
      if (!bundle?.id) throw new Error('vTPM import returned no bundle ID');
      setOpen(false);
      reset();
      onImported(bundle);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogTrigger asChild>
        <Button variant="outline" data-testid="vtpm-import-trigger" disabled={disabled} title={title} {...gate}>
          <Upload className="mr-2 h-4 w-4" />
          Import vTPM
        </Button>
      </DialogTrigger>
      <DialogContent>
        <form onSubmit={handleSubmit}>
          <DialogHeader>
            <DialogTitle>Import vTPM Bundle</DialogTitle>
            <DialogDescription>Upload a bundle archive exported from a platform server.</DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-4">
            <Label htmlFor="vtpm-import-file">Bundle archive (.tar.gz)</Label>
            <Input
              id="vtpm-import-file"
              type="file"
              data-testid="vtpm-import-file"
              accept=".tar.gz,.tgz,application/gzip"
              onChange={(e) => {
                setFile(e.target.files?.[0] ?? null);
                setError(null);
              }}
            />
            {error !== null && (
              <p data-testid="vtpm-import-error" role="alert" className="text-sm text-destructive">
                {error}
              </p>
            )}
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => handleOpenChange(false)}>
              Cancel
            </Button>
            <Button type="submit" data-testid="vtpm-import-submit" disabled={!file || busy}>
              {busy ? 'Importing...' : 'Import'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
