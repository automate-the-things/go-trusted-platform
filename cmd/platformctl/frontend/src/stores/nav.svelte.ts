/** The sidebar's selected view; App renders the view it names. */
class NavStore {
  active = $state('Dashboard');
}

export const nav = new NavStore();
