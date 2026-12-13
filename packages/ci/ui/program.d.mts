/** Types for `program.mjs` - one TypeScript program over the router UI's sources, as `tsc` sees them. */
import type ts from 'typescript'

export const SRC: string
export function sourceFiles(root: string): string[]
export function compilerOptions(root: string): ts.CompilerOptions
export function uiProgram(root: string): { program: ts.Program; checker: ts.TypeChecker; files: string[] }
export function rel(root: string, file: string): string
export function resolved(checker: ts.TypeChecker, node: ts.Node): ts.Symbol | null
export function lineOf(node: ts.Node): number
