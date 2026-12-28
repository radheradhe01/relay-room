import wasm from "../web/core.wasm";
export const core = new WebAssembly.Instance(wasm).exports;
