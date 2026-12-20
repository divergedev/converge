import { useId, useState, type FormEvent, type KeyboardEvent } from 'react';
import { MessageSquarePlus } from 'lucide-react';
import type { CommentOnChangeResponse, RunDiff } from '../gen/converge/v1/studio_pb.js';

export interface CommentOnChangeInput {
  workflowId: string;
  filePath: string;
  line: number;
  body: string;
  expectedHeadSha: string;
  requestChanges: boolean;
}

export interface DiffViewerProps {
  workflowId: string;
  diff: RunDiff;
  canComment: boolean;
  commentHint?: string;
  loading: boolean;
  onCommentOnChange?: (input: CommentOnChangeInput) => Promise<CommentOnChangeResponse | undefined>;
}

function classifyDiffLine(line: string): 'add' | 'del' | 'hunk' | 'meta' | 'ctx' {
  if (line.startsWith('@@')) {
    return 'hunk';
  }
  if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('diff ') || line.startsWith('index ')) {
    return 'meta';
  }
  if (line.startsWith('+')) {
    return 'add';
  }
  if (line.startsWith('-')) {
    return 'del';
  }
  return 'ctx';
}

export function DiffViewer({
  workflowId,
  diff,
  canComment,
  commentHint,
  loading,
  onCommentOnChange,
}: DiffViewerProps) {
  const [openFilePath, setOpenFilePath] = useState<string>('');
  const [lineInput, setLineInput] = useState('');
  const [bodyInput, setBodyInput] = useState('');
  const [requestChanges, setRequestChanges] = useState(false);
  const [touched, setTouched] = useState(false);
  const [bodyError, setBodyError] = useState('');
  const [statusByFile, setStatusByFile] = useState<Record<string, string>>({});
  const baseId = useId();

  function openComposer(path: string) {
    if (openFilePath === path) {
      setOpenFilePath('');
      return;
    }
    setOpenFilePath(path);
    setLineInput('');
    setBodyInput('');
    setRequestChanges(false);
    setTouched(false);
    setBodyError('');
  }

  function validateBody(val: string): string {
    return val.trim() ? '' : 'Enter a review comment before submitting.';
  }

  async function handleSubmit(e: FormEvent, filePath: string) {
    e.preventDefault();
    setTouched(true);
    const err = validateBody(bodyInput);
    setBodyError(err);
    if (err || !onCommentOnChange) {
      return;
    }
    const parsedLine = Number.parseInt(lineInput, 10);
    const res = await onCommentOnChange({
      workflowId,
      filePath,
      line: Number.isFinite(parsedLine) && parsedLine > 0 ? parsedLine : 0,
      body: bodyInput.trim(),
      expectedHeadSha: diff.headSha || '',
      requestChanges,
    });
    if (res) {
      setStatusByFile((prev) => ({
        ...prev,
        [filePath]: res.message || (res.postedToVcs ? 'Comment posted to VCS.' : 'Comment recorded in Studio.'),
      }));
      setOpenFilePath('');
      setBodyInput('');
      setLineInput('');
      setRequestChanges(false);
      setTouched(false);
      setBodyError('');
    }
  }

  function handleTextareaKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (e.nativeEvent.isComposing) {
      return;
    }
    if (e.key === 'Escape') {
      e.preventDefault();
      setOpenFilePath('');
    }
  }

  return (
    <div className="diff-viewer">
      <p className="field-hint">
        Base: {diff.baseSha || '—'} → Head: {diff.headSha || '—'} ({diff.totalFiles} files)
      </p>

      {diff.files.map((f, fileIdx) => {
        const lines = f.patch ? f.patch.split('\n') : [];
        const isComposerOpen = openFilePath === f.path;
        const formHeadingId = `${baseId}-cmt-h-${fileIdx}`;
        const lineFieldId = `${baseId}-line-${fileIdx}`;
        const bodyFieldId = `${baseId}-body-${fileIdx}`;
        const errId = `${baseId}-err-${fileIdx}`;
        const reqChangesId = `${baseId}-req-${fileIdx}`;
        const hintId = `${baseId}-hint-${fileIdx}`;
        const fileStatus = statusByFile[f.path];

        return (
          <details key={f.path} open className="diff-file">
            <summary className="diff-file-summary">
              <span className="diff-file-path">{f.path}</span>
              <span className="diff-file-stats">
                <span className="pill">{f.status || 'modified'}</span>
                <span className="pill" data-tone="ok">+{f.additions}</span>
                <span className="pill" data-tone="danger">-{f.deletions}</span>
              </span>
            </summary>

            <div className="diff-file-body">
              {f.patch ? (
                <pre className="diff-code" aria-label={`Patch for ${f.path}`}>
                  {lines.map((line, idx) => {
                    const kind = classifyDiffLine(line);
                    return (
                      <span key={idx} className={`diff-line diff-line-${kind}`}>
                        {line}
                        {idx < lines.length - 1 ? '\n' : ''}
                      </span>
                    );
                  })}
                </pre>
              ) : (
                <p className="field-hint">(no diff snippet)</p>
              )}

              {f.truncated ? (
                <p className="field-hint">Patch output was truncated at server bounds.</p>
              ) : null}

              {onCommentOnChange ? (
                <div className="diff-comment-controls">
                  <button
                    type="button"
                    className="btn"
                    disabled={!canComment || loading}
                    aria-expanded={isComposerOpen}
                    aria-describedby={!canComment && commentHint ? hintId : undefined}
                    onClick={() => openComposer(f.path)}
                  >
                    <MessageSquarePlus size={14} aria-hidden="true" /> Comment on file
                  </button>
                  {!canComment && commentHint ? (
                    <span id={hintId} className="field-hint">
                      {commentHint}
                    </span>
                  ) : null}
                  {fileStatus ? (
                    <span role="status" className="field-hint">
                      {fileStatus}
                    </span>
                  ) : null}
                </div>
              ) : null}

              {isComposerOpen && onCommentOnChange ? (
                <form
                  aria-labelledby={formHeadingId}
                  className="diff-comment-form"
                  noValidate
                  onSubmit={(e) => void handleSubmit(e, f.path)}
                >
                  <h4 id={formHeadingId} className="diff-comment-heading">
                    Review comment on <code>{f.path}</code>
                  </h4>
                  <div className="field">
                    <label htmlFor={lineFieldId}>Line number (optional)</label>
                    <input
                      id={lineFieldId}
                      name="line"
                      type="number"
                      min={1}
                      inputMode="numeric"
                      value={lineInput}
                      onChange={(e) => setLineInput(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor={bodyFieldId}>
                      Comment <span aria-hidden="true">*</span>
                    </label>
                    <textarea
                      id={bodyFieldId}
                      name="body"
                      rows={3}
                      required
                      value={bodyInput}
                      aria-invalid={Boolean(bodyError) || undefined}
                      aria-describedby={bodyError ? errId : undefined}
                      onChange={(e) => {
                        setBodyInput(e.target.value);
                        if (bodyError) {
                          setBodyError(validateBody(e.target.value));
                        }
                      }}
                      onBlur={() => {
                        if (touched || bodyInput.length > 0) {
                          setTouched(true);
                          setBodyError(validateBody(bodyInput));
                        }
                      }}
                      onKeyDown={handleTextareaKeyDown}
                    />
                    {bodyError ? (
                      <span id={errId} role="alert" className="field-error">
                        {bodyError}
                      </span>
                    ) : null}
                  </div>
                  <label className="checkbox-field" htmlFor={reqChangesId}>
                    <input
                      id={reqChangesId}
                      name="requestChanges"
                      type="checkbox"
                      checked={requestChanges}
                      onChange={(e) => setRequestChanges(e.target.checked)}
                    />
                    Request changes
                  </label>
                  <div className="action-row">
                    <button type="submit" className="btn btn-primary" disabled={loading}>
                      Post comment
                    </button>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => setOpenFilePath('')}
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              ) : null}
            </div>
          </details>
        );
      })}
    </div>
  );
}
