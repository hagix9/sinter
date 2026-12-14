import { defineCollection } from 'astro:content';
import { docsLoader, i18nLoader } from '@astrojs/starlight/loaders';
import { docsSchema, i18nSchema } from '@astrojs/starlight/schema';

export const collections = {
  docs: defineCollection({ loader: docsLoader(), schema: docsSchema() }),
  // UI string overrides. The files are empty objects: Starlight's built-in
  // en and ja strings are used unchanged. Defining the collection removes the
  // build warning that it does not exist (V19-DOC-02, P1-L01).
  i18n: defineCollection({ loader: i18nLoader(), schema: i18nSchema() }),
};
