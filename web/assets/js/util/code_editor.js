// CodeMirror with its linter is well over a megabyte; it is fetched when a JSON editor first opens.
const CodeEditor = {
    loading: null,
    files: [
        'codemirror.min.js', 'javascript.js', 'jshint.js', 'jsonlint.js', 'lint/lint.js', 'lint/javascript-lint.js',
        'hint/javascript-hint.js', 'fold/foldcode.js', 'fold/foldgutter.js', 'fold/brace-fold.js',
    ],
    addScript(src) {
        return new Promise((resolve, reject) => {
            const script = document.createElement('script');
            script.src = src;
            script.setAttribute('data-cfasync', 'false');
            script.onload = resolve;
            script.onerror = () => {
                script.remove();
                reject(new Error('could not load ' + src));
            };
            document.head.appendChild(script);
        });
    },
    // load resolves once all files have run, in order; a failed load is tried again next time
    load(dir, version) {
        if (!this.loading) {
            this.loading = this.files
                .reduce((done, file) => done.then(() => this.addScript(`${dir}${file}?${version}`)), Promise.resolve())
                .catch(err => {
                    this.loading = null;
                    throw err;
                });
        }
        return this.loading;
    },
};

if (typeof module !== 'undefined') {
    module.exports = { CodeEditor };
}
