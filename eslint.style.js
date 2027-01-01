import tseslint from "typescript-eslint"

const isKeyValue = (property) =>
  property.type === "Property" &&
  !property.shorthand &&
  !property.method &&
  property.kind === "init"

// Prettier keeps an object literal expanded when its first key starts a new line.
const multilineKeyValueObjects = {
  meta: {
    type: "layout",
    fixable: "whitespace",
    messages: {
      inline: "Put an object literal with a key: value pair on multiple lines.",
    },
  },
  create(context) {
    const source = context.sourceCode
    return {
      ObjectExpression(node) {
        if (!node.properties.some(isKeyValue)) {
          return
        }
        const openBrace = source.getFirstToken(node)
        const firstEntry = source.getTokenAfter(openBrace, {
          includeComments: true,
        })
        if (openBrace.loc.end.line !== firstEntry.loc.start.line) {
          return
        }
        context.report({
          node,
          messageId: "inline",
          fix: (fixer) => fixer.insertTextAfter(openBrace, "\n"),
        })
      },
    }
  },
}

export default [
  {
    ignores: [
      "dist/**",
      "dist-demo/**",
      "src/wasm/**",
      "src/sigstore/vendor.js",
      "vendor/**",
      "node_modules/**",
      "**/fixtures/**",
      "scripts/**",
      "examples/**",
      "standalone/**",
    ],
  },
  {
    files: ["**/*.ts", "**/*.js"],
    languageOptions: {
      parser: tseslint.parser,
    },
    plugins: {
      style: {
        rules: {
          "multiline-key-value-objects": multilineKeyValueObjects,
        },
      },
    },
    rules: {
      curly: ["error", "all"],
      "style/multiline-key-value-objects": "error",
    },
  },
]
