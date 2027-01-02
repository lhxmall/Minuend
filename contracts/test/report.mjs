import { runFlow } from './flow.mjs'

const reports = [await runFlow(998, 3000001), await runFlow(19529, 7200003)]
console.log(JSON.stringify(reports, null, 2))
