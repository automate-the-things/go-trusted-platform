// The view the sidebar has selected; Dashboard.svelte renders it.
class NavStore {
  active = $state('Dashboard');

  go(view: string) {
    this.active = view;
  }
}

export const nav = new NavStore();
