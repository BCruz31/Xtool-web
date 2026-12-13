set -eu
mkdir -p public
cp node_modules/tesseract.js/dist/tesseract.min.js node_modules/tesseract.js/dist/worker.min.js node_modules/tesseract.js-core/tesseract-core-lstm.wasm.js node_modules/@tesseract.js-data/eng/4.0.0_best_int/eng.traineddata.gz public/
