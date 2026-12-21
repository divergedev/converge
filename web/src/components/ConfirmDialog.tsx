import { useEffect, useId, useRef, type FormEvent, type ReactNode } from 'react';

export interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  cancelLabel?: string;
  destructive?: boolean;
  showReason?: boolean;
  requireReason?: boolean;
  reasonLabel?: string;
  reasonValue?: string;
  onReasonChange?: (value: string) => void;
  children?: ReactNode;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel,
  cancelLabel = 'Cancel',
  destructive = true,
  showReason = false,
  requireReason = false,
  reasonLabel = 'Reason',
  reasonValue = '',
  onReasonChange,
  children,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const descId = useId();
  const reasonId = useId();

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) {
      return;
    }
    if (open) {
      if (!dlg.open && typeof dlg.showModal === 'function') {
        dlg.showModal();
      }
      if (destructive) {
        cancelRef.current?.focus();
      }
    } else if (dlg.open && typeof dlg.close === 'function') {
      dlg.close();
      dlg.returnValue = '';
    }
  }, [open, destructive]);

  function handleCancelEvent(e: React.SyntheticEvent<HTMLDialogElement>) {
    e.preventDefault();
    if (dialogRef.current) {
      dialogRef.current.returnValue = '';
    }
    onCancel();
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (dialogRef.current) {
      dialogRef.current.returnValue = 'confirm';
    }
    onConfirm();
  }

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      aria-describedby={descId}
      onCancel={handleCancelEvent}
    >
      <h1 id={titleId} className="dialog-title">
        {title}
      </h1>
      <p id={descId}>{description}</p>
      <form method="dialog" onSubmit={handleSubmit}>
        {requireReason || showReason ? (
          <div className="field">
            <label htmlFor={reasonId}>{reasonLabel}</label>
            <input
              id={reasonId}
              type="text"
              value={reasonValue}
              onChange={(e) => onReasonChange?.(e.target.value)}
              required={requireReason}
            />
          </div>
        ) : null}
        {children}
        <div className="dialog-actions">
          <button
            ref={cancelRef}
            type="button"
            className="btn"
            autoFocus={destructive}
            onClick={() => {
              if (dialogRef.current) {
                dialogRef.current.returnValue = '';
              }
              onCancel();
            }}
          >
            {cancelLabel}
          </button>
          <button
            type="submit"
            className={destructive ? 'btn btn-danger' : 'btn btn-primary'}
            autoFocus={!destructive}
          >
            {confirmLabel}
          </button>
        </div>
      </form>
    </dialog>
  );
}
