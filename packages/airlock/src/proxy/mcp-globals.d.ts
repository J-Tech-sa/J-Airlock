// SPDX-License-Identifier: Apache-2.0
export {};

declare global {
  type HeadersInit =
    | Headers
    | readonly (readonly [string, string])[]
    | Record<string, string>;
}
