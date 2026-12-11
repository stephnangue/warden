// Puts a "New", "Updated" or "Deprecated" badge beside a page in the docs
// sidebar, from the page's frontmatter:
//
//   added: v0.23        the page is new in that release
//   updated: v0.23      the reader has to do something differently since it
//   deprecated: v0.23   what the page describes is on its way out
//
// Frontmatter rather than Starlight's own `sidebar.badge`, which has no tooltip
// and stays until someone remembers to remove it.

import { defineRouteMiddleware, type StarlightRouteData } from '@astrojs/starlight/route-data';
import { getCollection } from 'astro:content';

/**
 * The release "New" and "Updated" speak about. They show for this one only, so
 * moving it to the next release clears them all. "Deprecated" stays.
 */
const CURRENT_RELEASE = 'v0.23';

type SidebarEntry = StarlightRouteData['sidebar'][number];

interface Marks {
  added?: string | undefined;
  updated?: string | undefined;
  deprecated?: string | undefined;
}

interface DocsBadge {
  text: string;
  className: string;
  tooltip: string;
}

function badgeFor({ added, updated, deprecated }: Marks): DocsBadge | undefined {
  if (deprecated) {
    return {
      text: 'Deprecated',
      className: 'docs-badge docs-badge-deprecated',
      tooltip: `Deprecated since ${deprecated}`,
    };
  }
  if (added === CURRENT_RELEASE) {
    return { text: 'New', className: 'docs-badge docs-badge-new', tooltip: `New in ${added}` };
  }
  if (updated === CURRENT_RELEASE) {
    return {
      text: 'Updated',
      className: 'docs-badge docs-badge-updated',
      tooltip: `Updated for ${updated}`,
    };
  }
  return undefined;
}

function mark(entries: SidebarEntry[], badges: Map<string, DocsBadge>): void {
  for (const entry of entries) {
    if (entry.type === 'group') {
      mark(entry.entries, badges);
      continue;
    }
    const badge = badges.get(entry.href.replace(/^\/|\/$/g, ''));
    if (!badge) continue;
    entry.badge = { text: badge.text, variant: 'default', class: badge.className };
    entry.attrs = { ...entry.attrs, title: badge.tooltip };
  }
}

export const onRequest = defineRouteMiddleware(async (context) => {
  const badges = new Map<string, DocsBadge>();
  for (const page of await getCollection('docs')) {
    const badge = badgeFor(page.data);
    if (badge) badges.set(page.id, badge);
  }
  if (badges.size > 0) mark(context.locals.starlightRoute.sidebar, badges);
});
