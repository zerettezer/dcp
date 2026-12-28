(function() {
    // 1. CLEANUP PREVIOUS RUN
    if (window.__devLoader && typeof window.__devLoader.cleanup === 'function') {
        console.log('Cleaning up...');
        window.__devLoader.cleanup();
    }

    // Storage for cleanup tasks
    const cleanupTasks = [];
    const cleanup = () => {
        cleanupTasks.forEach(task => {
            try { task(); } catch (e) { console.error('Cleanup error:', e); }
        });
        cleanupTasks.length = 0;
    };

    window.__devLoader = {
        cleanup,
        registerCleanup: (fn) => cleanupTasks.push(fn)
    };

    // 2. CONFIGURATION
    const SCRIPT_URL = 'http://127.0.0.1:3000/js/script.js';
    const bustUrl = `${SCRIPT_URL}?t=${Date.now()}`;

    console.log(`Loading from: ${SCRIPT_URL}`);

    // 3. FETCH & EVALUATE DYNAMICALLY (Bypasses CSP inline restrictions)
    fetch(bustUrl)
        .then(response => {
            if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
            return response.text();
        })
        .then(code => {
            const executeScript = new Function('registerCleanup', code);
            executeScript(window.__devLoader.registerCleanup);
            console.log('SecChat overlay loaded. Bridge must run on 127.0.0.1:3000.');
        })
        .catch(err => {
            console.error('Failed to load. Start bridge.py first.', err);
        });
})();
