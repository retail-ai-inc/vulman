const path = require('node:path');

const repositoryRoot = path.resolve(__dirname, '../../..');
const uiRoot = path.join(repositoryRoot, 'cmd/vulman/ui');
const localesPath = path.join(repositoryRoot, 'cmd/vulman/locales');

module.exports = {repositoryRoot, uiRoot, localesPath};
