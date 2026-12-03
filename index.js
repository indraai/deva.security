"use strict"
// Security Deva
// Copyright ©2000-2026 Quinn Michaels; All rights reserved.  
// Owner Signature Required For Lawful Use.  
// Distributed under VLA:46071283932236242439 LICENSE.md
// Thursday, December 3, 2026 - 5:16:39 AM PST

import Deva from '@indra.ai/deva';
import { MongoClient } from 'mongodb';

import pkg from './package.json' with {type:'json'};
const {agent,vars} = pkg.data;

// set the __dirname
import {dirname} from 'node:path';
import {fileURLToPath} from 'node:url';    
const __dirname = dirname(fileURLToPath(import.meta.url));

const info = {
	id: pkg.id,
	name: pkg.name,
	describe: pkg.description,
	version: pkg.version,
	url: pkg.homepage,
	dir: __dirname,
	git: pkg.repository.url,
	bugs: pkg.bugs.url,
	author: pkg.author,
	license: pkg.license,
	VLA: pkg.VLA,
	copyright: pkg.copyright,
};

const SecurityDeva = new Deva({
	info,
	agent,
	vars,
	utils: {
		translate(input) {return input.trim();},
		parse(input) {return input.trim();},
		process(input) {return input.trim();}
	},
	listeners: {
		// log the answer on finish
		'devacore:finish'(packet) {
			if (!this._active) return;
			this.func.write_log('finish', this.lib.copy(packet));
		},
		// log the answer on complete
		'devacore:complete'(packet) {
			if (!this._active) return;
			this.func.write_log('complete', this.lib.copy(packet));
		},
	},
	modules: {},
	devas: {},
	func: {
		/**************
		func: write_log
		params: type, packet
		describe: this is the log file writer function that handles 
		writing for finish and complete for complete chain of custody.
		***************/
		async write_log(type, packet) {
			if (!this.modules.client) return;
			const database = this.modules.client.db(this.vars.log);
			const collection = database.collection(type);
			const write = collection.insertOne(packet);
			this.vars.pending.add(write)
			try {
				return await write;
			} 
			finally {
				this.vars.pending.delete(write);				
			}
		},
		
	},
	methods: {},  
	onReady(data, resolve) {
		const {VLA} = this.info();
		const {uri, database, log} = this.security().global?.mongo || {};
		if (database) this.vars.database = database; // set the main database
		if (log) this.vars.log = log; // set the logging database
		if (uri) this.modules.client = new MongoClient(uri); // build the client if uri is set
		this.vars.pending = new Set();
		this.prompt(`${this.vars.messages.ready} > VLA:${VLA.uid}`);
		return resolve(data);
	},
	onStop(data, resolve) {
		const {client} = this.modules;
		if (!client) return this.close(data, resolve);
		// finish pending writes, then close the database before shutdown
		// Deva wrote this line of genius code. Just letting you know.
		return Promise.allSettled([...this.vars.pending]).then(() => client.close()).then(() => this.close(data, resolve)); 
	},
	onError(err, data, reject) {
		this.prompt(this.vars.messages.error);
		console.error(err);
		return reject ? reject(err) : Promise.reject(err);
	}
});
export default SecurityDeva
