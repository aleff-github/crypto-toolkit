/**
 * Splits already validated JSON into tokens. Strings are scanned by hand because a
 * regex overflows the stack on strings with millions of escapes.
 */
function tokenize(input: string): string[] {
  const tokens: string[] = [];
  const tokenStart = /[{}[\]:,]|[^\s{}[\]:,"]+|"/g;
  let match: RegExpExecArray | null;

  while ((match = tokenStart.exec(input)) !== null) {
    if (match[0] !== '"') {
      tokens.push(match[0]);
      continue;
    }
    let end = match.index + 1;
    while (input[end] !== '"') {
      end += input[end] === '\\' ? 2 : 1;
    }
    tokens.push(input.slice(match.index, end + 1));
    tokenStart.lastIndex = end + 1;
  }

  return tokens;
}

/**
 * Re-indents (or minifies, with an empty indent) JSON by copying its tokens verbatim.
 * A JSON.parse/JSON.stringify round trip would silently change large integers,
 * decimals such as 1.0, and duplicate keys.
 *
 * Throws the native SyntaxError when the input is not valid JSON.
 */
export function formatJsonText(input: string, indent = '  '): string {
  JSON.parse(input);

  const tokens = tokenize(input);
  const out: string[] = [];
  let depth = 0;
  const newline = () => (indent ? `\n${indent.repeat(depth)}` : '');

  tokens.forEach((token, index) => {
    if (token === '{' || token === '[') {
      const next = tokens[index + 1];
      depth += 1;
      out.push(token);
      if (next !== '}' && next !== ']') out.push(newline());
    } else if (token === '}' || token === ']') {
      const previous = tokens[index - 1];
      depth -= 1;
      if (previous !== '{' && previous !== '[') out.push(newline());
      out.push(token);
    } else if (token === ',') {
      out.push(token, newline());
    } else if (token === ':') {
      out.push(indent ? ': ' : ':');
    } else {
      out.push(token);
    }
  });

  return out.join('');
}
