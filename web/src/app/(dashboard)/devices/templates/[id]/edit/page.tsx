import EditTemplateClient from './edit-template-client';

export function generateStaticParams() {
  return [{ id: '__placeholder__' }];
}

export default function Page() {
  return <EditTemplateClient />;
}
