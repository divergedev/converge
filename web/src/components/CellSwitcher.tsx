import { useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import { Check, ChevronDown, Globe } from 'lucide-react';
import type { StudioCellInfo } from '../gen/converge/v1/auth_pb.js';
import { isSafeHttpUrl } from '../api/client.js';

export interface CellSwitcherProps {
  currentRegion: string;
  currentDisplayName?: string;
  cells: StudioCellInfo[];
}

export function CellSwitcher({ currentRegion, currentDisplayName, cells }: CellSwitcherProps) {
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const itemRefs = useRef<Array<HTMLElement | null>>([]);
  const menuId = useId();
  const focusFirstOnOpenRef = useRef(false);

  const validCells = cells.filter(
    (c) => c.current || (Boolean(c.studioUrl) && isSafeHttpUrl(c.studioUrl)),
  );
  const displayLabel = currentDisplayName || currentRegion || 'single-cell';

  useEffect(() => {
    if (!open) {
      return;
    }
    if (focusFirstOnOpenRef.current) {
      focusFirstOnOpenRef.current = false;
      itemRefs.current[0]?.focus();
    }
    function handleOutsidePointer(e: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    function handleFocusIn(e: FocusEvent) {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    document.addEventListener('mousedown', handleOutsidePointer);
    document.addEventListener('focusin', handleFocusIn);
    return () => {
      document.removeEventListener('mousedown', handleOutsidePointer);
      document.removeEventListener('focusin', handleFocusIn);
    };
  }, [open]);

  if (validCells.length <= 1) {
    return (
      <span id="region-pill" className="pill">
        Region: {displayLabel}
      </span>
    );
  }

  function handleTriggerKeyDown(e: KeyboardEvent<HTMLButtonElement>) {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (!open) {
        focusFirstOnOpenRef.current = true;
        setOpen(true);
      } else {
        itemRefs.current[0]?.focus();
      }
    } else if (e.key === 'Escape' && open) {
      e.preventDefault();
      setOpen(false);
      triggerRef.current?.focus();
    }
  }

  function handleMenuKeyDown(e: KeyboardEvent<HTMLDivElement>) {
    const items = itemRefs.current.filter((el): el is HTMLElement => Boolean(el));
    if (items.length === 0) {
      return;
    }
    const idx = items.indexOf(document.activeElement as HTMLElement);
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      items[(idx + 1 + items.length) % items.length]?.focus();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      items[(idx - 1 + items.length) % items.length]?.focus();
    } else if (e.key === 'Home') {
      e.preventDefault();
      items[0]?.focus();
    } else if (e.key === 'End') {
      e.preventDefault();
      items[items.length - 1]?.focus();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      setOpen(false);
      triggerRef.current?.focus();
    } else if (e.key === 'Tab') {
      setOpen(false);
    }
  }

  return (
    <div ref={containerRef} className="cell-switcher">
      <button
        ref={triggerRef}
        id="region-pill"
        type="button"
        className="pill cell-switcher-trigger"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={menuId}
        onClick={() => setOpen((prev) => !prev)}
        onKeyDown={handleTriggerKeyDown}
      >
        <Globe size={14} aria-hidden="true" />
        <span>Region: {displayLabel}</span>
        <ChevronDown size={14} aria-hidden="true" />
      </button>

      {open ? (
        <div
          id={menuId}
          role="menu"
          aria-labelledby="region-pill"
          className="cell-menu"
          onKeyDown={handleMenuKeyDown}
        >
          {validCells.map((cell, idx) => {
            const label = cell.displayName || cell.region;
            if (cell.current) {
              return (
                <button
                  key={`cell-${cell.region}`}
                  ref={(el) => {
                    itemRefs.current[idx] = el;
                  }}
                  type="button"
                  role="menuitem"
                  aria-current="true"
                  className="cell-menu-item is-current"
                  onClick={() => {
                    setOpen(false);
                    triggerRef.current?.focus();
                  }}
                >
                  <Check size={14} aria-hidden="true" />
                  <span>{label}</span>
                  <span className="hint">(current)</span>
                </button>
              );
            }
            return (
              <a
                key={`cell-${cell.region}`}
                ref={(el) => {
                  itemRefs.current[idx] = el;
                }}
                role="menuitem"
                href={cell.studioUrl}
                rel="noopener noreferrer"
                className="cell-menu-item"
                onClick={() => setOpen(false)}
              >
                <Globe size={14} aria-hidden="true" />
                <span>{label}</span>
                <span className="hint" aria-hidden="true">↗</span>
              </a>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}
