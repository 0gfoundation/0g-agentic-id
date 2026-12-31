const real = globalThis.fetch;
const models = ['glm-5.3', 'glm-5.3-flash'].map((id) => ({ id, supported_formats: ['openai'], supported_parameters: ['tools'] }));

globalThis.fetch = (input, init) => new URL(input?.url ?? input).hostname === 'router-api.0g.ai'
  ? Promise.resolve(Response.json({ data: models }))
  : real(input, init);
