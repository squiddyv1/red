"use client";

import dynamic from "next/dynamic";

// react-markdown + remark-gfm are ~144 KB raw; the renderer is fetched on first
// use so routes with no markdown never ship it.
const MarkdownBody = dynamic(() => import("./markdown-body").then((m) => m.MarkdownBody), {
  ssr: false,
  loading: () => <div className="min-w-0" />,
});

export function Markdown({ text }: { text: string }) {
  return <MarkdownBody text={text} />;
}
