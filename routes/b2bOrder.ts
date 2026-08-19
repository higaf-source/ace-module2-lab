/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function stripComments (code: string): string {
  // Strip block comments
  let stripped = code.replace(/\/\*[\s\S]*?\*\//g, '')
  // Strip line comments
  stripped = stripped.replace(/\/\/.*/g, '')
  return stripped
}

function decodeEscapes (str: string): string {
  // Decode \u{XXXX}
  let decoded = str.replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => {
    try {
      return String.fromCodePoint(parseInt(hex, 16))
    } catch {
      return ''
    }
  })

  // Decode \uXXXX
  decoded = decoded.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => {
    return String.fromCharCode(parseInt(hex, 16))
  })

  // Decode \xXX
  decoded = decoded.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => {
    return String.fromCharCode(parseInt(hex, 16))
  })

  // Decode \OOO (1 to 3 octal digits)
  decoded = decoded.replace(/\\([0-7]{1,3})/g, (_, octal) => {
    return String.fromCharCode(parseInt(octal, 8))
  })

  return decoded
}

function hasDangerousComputedAccess (code: string): boolean {
  const stripped = stripComments(code)
  
  // Find all matches of computed brackets
  const regex = /[\w)\]}`"']\s*\[/g
  let match
  while ((match = regex.exec(stripped)) !== null) {
    const bracketIndex = match.index + match[0].length - 1 // The index of '['
    
    // Find the matching ']'
    let depth = 1
    let j = bracketIndex + 1
    let content = ''
    let foundClosing = false
    
    while (j < stripped.length) {
      const char = stripped[j]
      if (char === '[') {
        depth++
      } else if (char === ']') {
        depth--
        if (depth === 0) {
          foundClosing = true
          break
        }
      }
      content += char
      j++
    }
    
    if (!foundClosing) {
      // Unbalanced brackets, unsafe
      return true
    }
    
    // Check if the content inside the brackets is a pure non-negative integer
    if (!/^\s*[0-9]+\s*$/.test(content)) {
      return true
    }
  }
  
  return false
}

function hasForbiddenKeywords (code: string): boolean {
  const stripped = stripComments(code)
  const decoded = decodeEscapes(stripped)

  const forbiddenRegex = /\b(constructor|prototype|__proto__|getPrototypeOf|getOwnPropertyDescriptor|getOwnPropertyDescriptors|getOwnPropertyNames|getOwnPropertySymbols|defineProperties|defineProperty|Reflect|Proxy|process|require|module|global|Function|eval|exec|spawn|child_process|import|vm|Buffer|Object|Array|String|Number|Boolean|Error|this)\b/i

  return forbiddenRegex.test(decoded)
}

function isSafeInput (code: string): boolean {
  if (hasDangerousComputedAccess(code)) {
    return false
  }
  if (hasForbiddenKeywords(code)) {
    return false
  }
  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        if (!isSafeInput(orderLinesData)) {
          throw new Error('Blocked dangerous execution attempt.')
        }
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
