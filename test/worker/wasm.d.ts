// workerd imports a .wasm module as a compiled WebAssembly.Module.
declare module "*.wasm" {
  const module: WebAssembly.Module
  export default module
}
