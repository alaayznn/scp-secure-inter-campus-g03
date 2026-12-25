import {finalizePresentation} from 'file:///C:/Users/alaay/.codex/plugins/cache/openai-primary-runtime/presentations/26.1123.11515/skills/presentations/container_tools/artifact_tool_utils.mjs';
const root='D:/SCP project/recursion_translation';
const skill='C:/Users/alaay/.codex/plugins/cache/openai-primary-runtime/presentations/26.1123.11515/skills/presentations';
const result=await finalizePresentation({
workspaceDir:root,candidatePath:root+'/.build/candidate_rtl.pptx',finalPath:root+'/output/Recursion_Arabic_Translated.pptx',
pythonExecutable:'C:/Users/alaay/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe',
integrityValidatorPath:skill+'/container_tools/inspect_presentation_package_integrity.py',
layoutValidatorPath:skill+'/container_tools/inspect_presentation_layout_geometry.py',
layoutArgs:['--expected-slide-size-emu','9144000,13716000','--validate-bullet-geometry','--validate-heading-fit'],
explicitTotalSlideCount:19,requiredNativeTableOwnerSlides:[],requiredNativeChartOwnerSlides:[],
fontPolicy:{basis:'design',families:['Arial']},
verifyArtifactToolImport:true,receiptPath:root+'/.build/validation-final.json'
});
console.log(JSON.stringify(result));
