// The demo's code editor: CodeMirror 6 with Python and Ruby highlighting,
// bundled by `npm run build` into web/editor.js (one file, no CDN).
import { EditorView, basicSetup } from "codemirror";
import { EditorState, Compartment, Prec } from "@codemirror/state";
import { keymap } from "@codemirror/view";
import { indentWithTab } from "@codemirror/commands";
import { python } from "@codemirror/lang-python";
import { StreamLanguage } from "@codemirror/language";
import { ruby } from "@codemirror/legacy-modes/mode/ruby";
import { yaml } from "@codemirror/legacy-modes/mode/yaml";
import { dockerFile } from "@codemirror/legacy-modes/mode/dockerfile";
import { oneDark } from "@codemirror/theme-one-dark";

const langs = { python: () => python(), ruby: () => StreamLanguage.define(ruby), yaml: () => StreamLanguage.define(yaml), dockerfile: () => StreamLanguage.define(dockerFile), text: () => [] };

// An editor in `parent`. `onRun` is called for Ctrl/Cmd-Enter.
export function makeEditor(parent, { doc = "", lang = "python", onRun = () => {}, onChange = () => {} } = {}) {
  const language = new Compartment();
  const view = new EditorView({
    parent,
    state: EditorState.create({
      doc,
      extensions: [
        basicSetup,
        // Before basicSetup's own Mod-Enter (insert a blank line).
        Prec.highest(keymap.of([{ key: "Mod-Enter", run: () => { onRun(); return true; } }, { key: "Mod-s", run: () => { onRun(false); return true; } }, indentWithTab])),
        language.of((langs[lang] ?? langs.text)()),
        oneDark,
        EditorView.lineWrapping,
        EditorView.updateListener.of((u) => { if (u.docChanged) onChange(); }),
        EditorView.theme({ "&": { height: "100%", fontSize: "13px" }, ".cm-scroller": { fontFamily: "'Geist Mono', ui-monospace, monospace" } }),
      ],
    }),
  });
  return {
    view,
    get text() { return view.state.doc.toString(); },
    set(text, lang) {
      view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: text }, effects: language.reconfigure((langs[lang] ?? langs.text)()) });
    },
    setLang(lang) { view.dispatch({ effects: language.reconfigure((langs[lang] ?? langs.text)()) }); },
    focus() { view.focus(); },
  };
}
