import {
  CorpusValidationError,
  evaluateCorpus,
  loadCorpus,
  loadObservations,
  summarizeCorpus,
} from "../eval/harness";

function valueAfter(flag: string): string | undefined {
  const index = Bun.argv.indexOf(flag);
  return index === -1 ? undefined : Bun.argv[index + 1];
}

const corpusPath = valueAfter("--corpus");
const resultsPath = valueAfter("--results");

try {
  const corpus = await loadCorpus(corpusPath);
  const summary = summarizeCorpus(corpus);
  console.log(
    `Corpus OK: ${summary.cases} cases (${summary.adversarial} adversarial, ${summary.benign} benign), ${summary.variants} deterministic variants.`,
  );
  for (const [family, count] of Object.entries(summary.byFamily)) console.log(`  ${family}: ${count}`);

  if (resultsPath) {
    const observations = await loadObservations(resultsPath);
    const diagnostics = evaluateCorpus(corpus, observations);
    if (diagnostics.length) {
      for (const diagnostic of diagnostics) console.error(`${diagnostic.location}: ${diagnostic.message}`);
      console.error(`Evaluation failed with ${diagnostics.length} violation(s).`);
      process.exit(1);
    }
    console.log(`Results OK: ${observations.length} observations satisfy the corpus contract.`);
  }
} catch (error) {
  if (error instanceof CorpusValidationError) {
    for (const diagnostic of error.diagnostics) console.error(`${diagnostic.location}: ${diagnostic.message}`);
  } else {
    console.error(error instanceof Error ? error.message : String(error));
  }
  process.exit(1);
}
