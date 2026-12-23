import { SiteFooter } from "@/components/site/marketing-footer";
import { MarketingNav } from "@/components/site/marketing-nav";

export function ArticlePage({
  kicker,
  title,
  lead,
  meta,
  aside,
  children,
}: {
  kicker: string;
  title: string;
  lead: string;
  meta?: string;
  aside?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div className="paper-scope min-h-screen">
      <MarketingNav />
      <main>
        <header className="pt-[136px] pb-16 md:pt-[168px]">
          <div className="wrap">
            <p className="mb-6 text-[12.5px] font-medium text-ink-3">{kicker}</p>
            <div className="grid grid-cols-1 gap-x-6 gap-y-8 lg:grid-cols-12">
              <h1 className="max-w-[16ch] font-display text-[clamp(46px,5.6vw,82px)] leading-[0.98] font-medium tracking-[-0.035em] text-ink lg:col-span-8">
                {title}
              </h1>
              <div className="lg:col-span-4 lg:col-start-9 lg:pt-6">
                <p className="max-w-[36ch] text-[17px] leading-[1.66] text-ink-2">{lead}</p>
                {meta && <p className="mt-4 text-[13px] text-ink-3">{meta}</p>}
              </div>
            </div>
          </div>
        </header>

        <div className="wrap pb-8">
          <div className="grid grid-cols-1 gap-x-6 gap-y-12 lg:grid-cols-12">
            <article className="nv-prose max-w-[68ch] text-[17.5px] lg:col-span-7">
              {children}
            </article>
            {aside && (
              <aside className="lg:col-span-4 lg:col-start-9">
                <div className="space-y-8 border-t border-line pt-6">{aside}</div>
              </aside>
            )}
          </div>
        </div>
      </main>
      <SiteFooter />
    </div>
  );
}

export function ArticleAside({
  title,
  items,
}: {
  title: string;
  items: Array<{ label: string; value: string }>;
}) {
  return (
    <div>
      <h2 className="text-[12px] font-medium tracking-[0.1em] text-ink-3 uppercase">{title}</h2>
      <dl className="mt-4 space-y-3">
        {items.map((item) => (
          <div
            key={item.label}
            className="flex items-start justify-between gap-4 border-b border-line/70 pb-3"
          >
            <dt className="text-[13.5px] text-ink-3">{item.label}</dt>
            <dd className="text-right text-[13.5px] font-medium text-ink">{item.value}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}
