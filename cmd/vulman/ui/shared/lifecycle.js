// Feature modules request page refreshes through these hooks, so they do not
// import the application coordinator. Connected once before events or boot.
let lifecycle;
export function connectUI(handlers) {lifecycle = handlers;}
export function refresh(...args) {return lifecycle.refresh(...args);}
export function render(...args) {return lifecycle.render(...args);}
export function pollInfrastructure(...args) {return lifecycle.pollInfrastructure(...args);}
