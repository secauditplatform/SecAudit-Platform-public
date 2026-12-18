import { useEffect, useRef, useState } from "react";

type ProfileOption = { id: number; profile_name: string };

export function ProfileMultiSelect({
  id,
  options,
  value,
  onChange,
  onOpenChange,
  placeholder,
}: {
  id: string;
  options: ProfileOption[];
  value: number[];
  onChange: (ids: number[]) => void;
  onOpenChange?: (open: boolean) => void;
  placeholder: string;
}) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    onOpenChange?.(open);
  }, [open, onOpenChange]);

  useEffect(() => {
    if (!open) return;
    const onPointer = (event: MouseEvent) => {
      if (!rootRef.current?.contains(event.target as Node)) setOpen(false);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onPointer);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onPointer);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const selected = options.filter((option) => value.includes(option.id));
  const label = selected.length ? selected.map((option) => option.profile_name).join(", ") : placeholder;

  const toggle = (profileId: number) => {
    const next = options
      .filter((option) => (option.id === profileId ? !value.includes(profileId) : value.includes(option.id)))
      .map((option) => option.id);
    onChange(next);
  };

  return (
    <div className={`pf-profile-select${open ? " is-open" : ""}`} ref={rootRef}>
      <button
        type="button"
        id={id}
        className="pf-select pf-profile-select__button"
        aria-expanded={open}
        aria-haspopup="listbox"
        onClick={() => setOpen((current) => !current)}
      >
        <span>{label}</span>
      </button>
      {open ? (
        <ul className="pf-profile-select__menu" role="listbox" aria-multiselectable="true">
          {options.map((option) => {
            const checked = value.includes(option.id);
            return (
              <li key={option.id}>
                <label>
                  <input
                    className="pf-checkbox-control"
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggle(option.id)}
                  />
                  {option.profile_name}
                </label>
              </li>
            );
          })}
        </ul>
      ) : null}
    </div>
  );
}
