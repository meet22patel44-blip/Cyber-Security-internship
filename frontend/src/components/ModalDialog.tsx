import React, { useEffect, useId, useRef } from 'react'
import { X } from 'lucide-react'

interface ModalDialogProps {
  open: boolean
  title: string
  onClose: () => void
  children: React.ReactNode
}

export function ModalDialog({ open, title, onClose, children }: ModalDialogProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null)
  const titleId = useId()

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return

    if (open && !dialog.open) {
      dialog.showModal()
    } else if (!open && dialog.open) {
      dialog.close()
    }
  }, [open])

  const handleClose = () => {
    const dialog = dialogRef.current
    if (dialog) {
      dialog.returnValue = ''
    }
    onClose()
  }

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      onClose={handleClose}
      className="w-full"
    >
      <div className="flex items-center justify-between border-b border-slate-800 px-6 py-4">
        <h1 id={titleId} className="text-lg font-semibold text-slate-100">
          {title}
        </h1>
        <button
          type="button"
          onClick={handleClose}
          aria-label={`Close ${title}`}
          className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-slate-400 hover:bg-slate-800 hover:text-slate-100"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>
      <div className="max-h-[calc(90vh-4.5rem)] overflow-y-auto px-6 py-5">{children}</div>
    </dialog>
  )
}
