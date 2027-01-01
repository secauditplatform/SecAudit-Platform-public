import { useEffect, useRef, useState, type CSSProperties } from "react";
import { createPortal } from "react-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { api } from "../api/client";
import { useTranslation } from "../i18n/I18nProvider";
import { IconBell } from "./ui/Icons";
import { qk } from "../api/queryKeys";

type PopBox = { top: number; right: number; width: number; caret: number };

function placePop(button: HTMLButtonElement): PopBox {
  const rect = button.getBoundingClientRect();
  const gutter = 12;
  const viewport = window.innerWidth;
  if (viewport < 640) {
    const width = viewport - gutter * 2;
    const right = gutter;
    const caret = Math.max(8, Math.min(width - 18, rect.left + rect.width / 2 - gutter - 5));
    return { top: rect.bottom + 10, right, width, caret };
  }
  const right = Math.max(gutter, viewport - rect.right);
  const width = Math.min(320, viewport - right - gutter);
  const panelRight = viewport - right;
  const caret = Math.max(8, panelRight - (rect.left + rect.width / 2) - 5);
  return { top: rect.bottom + 14, right, width, caret };
}

export function InboxBell() {
  const { t, dateLocale } = useTranslation();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [box, setBox] = useState<PopBox | null>(null);
  const rootRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const popRef = useRef<HTMLDivElement>(null);
  const inbox = useQuery({
    queryKey: qk.of("inbox"),
    queryFn: ({ signal }) => api.inbox(signal),
    refetchInterval: 30000,
  });
  const unread = inbox.data?.unread ?? 0;

  useEffect(() => {
    if (!open) return;
    const update = () => {
      if (buttonRef.current) setBox(placePop(buttonRef.current));
    };
    update();
    const onPointer = (event: MouseEvent) => {
      const target = event.target as Node;
      if (rootRef.current?.contains(target) || popRef.current?.contains(target)) return;
      setOpen(false);
    };
    window.addEventListener("resize", update);
    window.addEventListener("scroll", update, true);
    document.addEventListener("mousedown", onPointer);
    return () => {
      window.removeEventListener("resize", update);
      window.removeEventListener("scroll", update, true);
      document.removeEventListener("mousedown", onPointer);
    };
  }, [open]);

  const openItem = async (id: number, href: string, read: boolean) => {
    setOpen(false);
    if (!read) {
      await api.markInboxRead(id);
      void queryClient.invalidateQueries({ queryKey: qk.of("inbox") });
    }
    navigate(href);
  };

  return (
    <div className="pf-inbox" ref={rootRef}>
      <button
        ref={buttonRef}
        type="button"
        className="pf-settings__trigger"
        aria-label={t("inbox.bell")}
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
      >
        <IconBell />
        {unread > 0 ? <span className="pf-inbox__count">{unread > 99 ? "99+" : unread}</span> : null}
      </button>
      {open && box
        ? createPortal(
            <div
              ref={popRef}
              className="pf-inbox__pop"
              role="dialog"
              aria-label={t("inbox.bell")}
              style={{ top: box.top, right: box.right, width: box.width, "--pf-inbox-caret": `${box.caret}px` } as CSSProperties}
            >
              <div className="pf-inbox__panel">
                <div className="pf-inbox__head">
                  <strong>{t("inbox.bell")}</strong>
                  <span className="pf-inbox__actions">
                    {inbox.data?.items.length ? (
                      <button
                        type="button"
                        className="pf-inbox__clear"
                        onClick={() => {
                          void api.clearInbox().then(() => queryClient.invalidateQueries({ queryKey: qk.of("inbox") }));
                        }}
                      >
                        {t("inbox.clear")}
                      </button>
                    ) : null}
                    {unread > 0 ? (
                      <button
                        type="button"
                        className="pf-inbox__mark"
                        onClick={() => {
                          void api.markInboxReadAll().then(() => queryClient.invalidateQueries({ queryKey: qk.of("inbox") }));
                        }}
                      >
                        {t("inbox.markAll")}
                      </button>
                    ) : null}
                  </span>
                </div>
                {inbox.data?.items.length ? (
                  <ul className="pf-inbox__list">
                    {inbox.data.items.map((item) => (
                      <li key={item.id}>
                        <button
                          type="button"
                          className={`pf-inbox__item${item.read ? "" : " pf-inbox__item--unread"}`}
                          onClick={() => void openItem(item.id, item.href, item.read)}
                        >
                          <span className="pf-inbox__title">{t(`notifications.eventNames.${item.event_type}`)}</span>
                          <span className="pf-inbox__body">
                            {item.waiver_id != null
                              ? t("inbox.waiverLine", { rule: item.rule_name ?? "", days: item.days_left ?? 0 })
                              : t("inbox.runLine", { job: item.job_name ?? "", id: item.run_id ?? "" })}
                          </span>
                          <time className="pf-inbox__time" dateTime={item.created_at}>
                            {new Date(item.created_at).toLocaleString(dateLocale, {
                              day: "2-digit",
                              month: "short",
                              hour: "2-digit",
                              minute: "2-digit",
                            })}
                          </time>
                        </button>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <div className="pf-inbox__empty">
                    <IconBell />
                    <p>{t("inbox.empty")}</p>
                  </div>
                )}
              </div>
            </div>,
            document.body
          )
        : null}
    </div>
  );
}
