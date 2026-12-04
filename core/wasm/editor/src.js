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
import { linter, lintGutter } from "@codemirror/lint";

const langs = { python: () => python(), ruby: () => StreamLanguage.define(ruby), yaml: () => StreamLanguage.define(yaml), dockerfile: () => StreamLanguage.define(dockerFile), text: () => [] };

// An editor in `parent`. `onRun` is called for Ctrl/Cmd-Enter.
// `lint(text, lang)` -> [{ line, col, severity, message }] (from 1), or null
// for a language with no linter; run a moment after typing stops.
export function makeEditor(parent, { doc = "", lang = "python", onRun = () => {}, onChange = () => {}, lint = null, onLint = () => {} } = {}) {
  const language = new Compartment();
  let curLang = lang;
  const source = (view) => {
    const found = lint ? lint(view.state.doc.toString(), curLang) : null;
    onLint(found, curLang);
    return (found ?? []).map((p) => {
      const l = view.state.doc.line(Math.min(Math.max(p.line, 1), view.state.doc.lines));
      const from = Math.min(l.from + p.col - 1, l.to);
      return { from, to: Math.max(l.to, from), severity: p.severity, message: p.message, source: p.rule };
    });
  };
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
        lintGutter(),
        linter(source, { delay: 400 }),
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
      curLang = lang;
      view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: text }, effects: language.reconfigure((langs[lang] ?? langs.text)()) });
    },
    setLang(lang) { curLang = lang; view.dispatch({ effects: language.reconfigure((langs[lang] ?? langs.text)()) }); },
    focus() { view.focus(); },
  };
}
