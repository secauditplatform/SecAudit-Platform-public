import { useEffect, useState, type ComponentType } from "react";
import type { EditorProps } from "@monaco-editor/react";

let editorPromise: Promise<ComponentType<EditorProps>> | null = null;

function loadMonacoEditor(): Promise<ComponentType<EditorProps>> {
  if (!editorPromise) {
    // monacoSetup binds the local monaco build before the editor asks the CDN.
    editorPromise = import("../monacoSetup").then(() =>
      import("@monaco-editor/react").then((mod) => mod.default),
    );
  }
  return editorPromise;
}

export function MonacoEditor(props: EditorProps) {
  const [Editor, setEditor] = useState<ComponentType<EditorProps> | null>(null);

  useEffect(() => {
    let cancelled = false;
    void loadMonacoEditor().then((Loaded) => {
      if (!cancelled) setEditor(() => Loaded);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  if (!Editor) return null;
  return <Editor {...props} />;
}
