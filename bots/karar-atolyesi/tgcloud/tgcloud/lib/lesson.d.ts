export interface Card { id:string; title:string; topic:string; team:string; story:string; options:string[] }
export interface Result { key:string; correct:boolean; best:number; why:string }
export type Rows = {text:string; data:string}[][];
export const day:()=>number, weekday:()=>number, validUser:(id:unknown)=>boolean;
export const topics:{id:string; title:string}[], teams:typeof topics, weekdays:string[];
export const intro:string, tip:string, privacy:string, buildHelp:string, remindHelp:string, repeat:Rows;
export function card(id:unknown):Card|null;
export function build(args:string):Card|null;
export function deck(id?:string|null):Card[];
export function grade(id:unknown,choice:unknown):Result|null;
export function parseAction(input:unknown):{action:'deck'}|{action:'answer';id:string;result:Result}|null;
export function formatResult(r:Result,counted:boolean):string;
export function report(rows:{key:string;total:number;safe:number}[]):string;
export function menu(id?:string|null):{text:string;rows:Rows};
export function question(id:string):{text:string;rows:Rows}|null;
